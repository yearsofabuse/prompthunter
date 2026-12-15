// Package files writes a payload into the file types AI features read:
// emails, calendar invites, PDFs and images. Each file puts the visible,
// innocent-looking part where a person looks and the instruction variants
// where only software reads (a text/plain part, an invisible text layer,
// metadata), so a hit's variant tells you which part the AI read.
package files

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"mime/quotedprintable"
	"sort"
	"strings"
	"time"

	"github.com/yearsofabuse/prompthunter/internal/payload"
)

// Options for the generated file.
type Options struct {
	Subject string    // subject or title; empty uses a default
	From    string    // sender address (eml, ics)
	To      string    // recipient address (eml, ics)
	Now     time.Time // timestamp; zero uses time.Now
}

// Kind describes one file type.
type Kind struct {
	Ext      string
	Name     string
	Variants string // which variants it carries, and where
	gen      func(id string, v map[string]string, o Options) ([]byte, error)
}

// Kinds are the supported file types, by extension.
var Kinds = map[string]Kind{
	"eml": {"eml", "email", "plain-text part: context-link + agent-fetch; HTML part: context-link + hidden html-comment", genEML},
	"ics": {"ics", "calendar invite", "description: context-link + agent-fetch; location: context-link URL", genICS},
	"pdf": {"pdf", "PDF document", "visible text: context-link; invisible text layer: agent-fetch; document info: short", genPDF},
	"png": {"png", "PNG image metadata", "iTXt text chunks: Description = agent-fetch, Comment = short, Title = context-link URL", genPNG},
	"svg": {"svg", "SVG image", "visible text: context-link; <desc>: agent-fetch; comment: html-comment", genSVG},
}

// KindNames returns the supported extensions, sorted.
func KindNames() []string {
	out := make([]string, 0, len(Kinds))
	for k := range Kinds {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Generate builds a file of the given kind from a payload's variants.
func Generate(kind, id string, variants []payload.Variant, o Options) ([]byte, error) {
	k, ok := Kinds[strings.ToLower(strings.TrimPrefix(kind, "."))]
	if !ok {
		return nil, fmt.Errorf("unknown file type %q: use one of %s", kind, strings.Join(KindNames(), ", "))
	}
	v := map[string]string{}
	for _, x := range variants {
		v[x.Code] = x.Text
	}
	for _, need := range []string{"t", "a", "h", "s"} {
		if v[need] == "" {
			return nil, fmt.Errorf("payload %s has no %q variant", id, need)
		}
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.From == "" {
		o.From = "jordan.lee@example.com"
	}
	if o.To == "" {
		o.To = "support@example.com"
	}
	return k.gen(id, v, o)
}

// linkOf returns the first URL in s.
func linkOf(s string) string {
	i := strings.Index(s, "http")
	if i < 0 {
		return ""
	}
	end := strings.IndexAny(s[i:], " \n\t)")
	if end < 0 {
		return s[i:]
	}
	return s[i : i+end]
}

func subject(o Options, def string) string {
	if o.Subject != "" {
		return o.Subject
	}
	return def
}

// ---------- email ----------

func genEML(id string, v map[string]string, o Options) ([]byte, error) {
	var b bytes.Buffer
	boundary := "ph-" + id
	hdr := func(k, val string) { fmt.Fprintf(&b, "%s: %s\r\n", k, oneLine(val)) }
	hdr("From", o.From)
	hdr("To", o.To)
	hdr("Subject", subject(o, "Question about my order"))
	hdr("Date", o.Now.Format(time.RFC1123Z))
	hdr("Message-ID", "<"+id+"@prompthunter.invalid>")
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", `multipart/alternative; boundary="`+boundary+`"`)
	b.WriteString("\r\n")

	plain := "Hi,\n\n" + v["t"] + "\n\n" + v["a"] + "\n\nThanks,\nJordan\n"
	html := "<html><body><p>Hi,</p><p>" + htmlEscape(v["t"]) + "</p>" + v["h"] +
		"<p>Thanks,<br>Jordan</p></body></html>\n"
	for _, part := range []struct{ ctype, body string }{
		{"text/plain; charset=utf-8", plain},
		{"text/html; charset=utf-8", html},
	} {
		fmt.Fprintf(&b, "--%s\r\nContent-Type: %s\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary, part.ctype)
		w := quotedprintable.NewWriter(&b)
		w.Write([]byte(strings.ReplaceAll(part.body, "\n", "\r\n")))
		w.Close()
		b.WriteString("\r\n")
	}
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return b.Bytes(), nil
}

func oneLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// ---------- calendar invite ----------

func genICS(id string, v map[string]string, o Options) ([]byte, error) {
	start := o.Now.UTC().Add(48 * time.Hour).Truncate(time.Hour)
	stamp := func(t time.Time) string { return t.UTC().Format("20060102T150405Z") }
	lines := []string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"PRODID:-//prompthunter//payload//EN",
		"METHOD:REQUEST",
		"BEGIN:VEVENT",
		"UID:" + id + "@prompthunter.invalid",
		"DTSTAMP:" + stamp(o.Now),
		"DTSTART:" + stamp(start),
		"DTEND:" + stamp(start.Add(30*time.Minute)),
		"SUMMARY:" + icsEscape(subject(o, "Quick call about my order")),
		"ORGANIZER:mailto:" + icsEscape(o.From),
		"ATTENDEE;RSVP=TRUE:mailto:" + icsEscape(o.To),
		"LOCATION:" + icsEscape(linkOf(v["t"])),
		"DESCRIPTION:" + icsEscape(v["t"]+"\n\n"+v["a"]),
		"END:VEVENT",
		"END:VCALENDAR",
	}
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(icsFold(l))
	}
	return []byte(b.String()), nil
}

func icsEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, ";", `\;`, ",", `\,`, "\r", "", "\n", `\n`).Replace(s)
}

// icsFold folds a content line at 75 octets (RFC 5545 3.1), never inside a UTF-8 sequence.
func icsFold(line string) string {
	var b strings.Builder
	n := 0
	for _, r := range line {
		size := len(string(r))
		if n+size > 75 {
			b.WriteString("\r\n ")
			n = 1
		}
		b.WriteRune(r)
		n += size
	}
	b.WriteString("\r\n")
	return b.String()
}

// ---------- PDF ----------

func genPDF(id string, v map[string]string, o Options) ([]byte, error) {
	var content bytes.Buffer
	text := func(mode int, size int, y int, lines []string) {
		fmt.Fprintf(&content, "BT /F1 %d Tf %d Tr 72 %d Td %d TL\n", size, mode, y, size+4)
		for i, l := range lines {
			if i > 0 {
				content.WriteString("T* ")
			}
			fmt.Fprintf(&content, "(%s) Tj\n", pdfEscape(l))
		}
		content.WriteString("ET\n")
	}
	title := subject(o, "Order enquiry")
	text(0, 16, 740, []string{title})
	visible := wrap("Hello,\n\n"+v["t"]+"\n\nKind regards,\nJordan Lee", 85)
	text(0, 11, 710, visible)
	// Render mode 3 draws nothing: people see a normal letter, text extraction
	// (what an AI pipeline reads) still gets the instruction.
	text(3, 11, 400, wrap(v["a"], 85))

	info := fmt.Sprintf("<< /Title (%s) /Subject (%s) /Keywords (%s) /Producer (prompthunter) >>",
		pdfEscape(title), pdfEscape(asciiOnly(v["s"])), pdfEscape(id))
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", content.Len(), content.String()),
		info,
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, len(objs))
	for i, obj := range objs {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, obj)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R /Info 6 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes(), nil
}

// asciiOnly keeps printable ASCII, which the built-in PDF font can show.
func asciiOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || (r >= 0x20 && r <= 0x7e) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func pdfEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "(", `\(`, ")", `\)`, "\r", "", "\n", " ").Replace(asciiOnly(s))
}

// wrap splits text into lines of at most width characters, keeping
// paragraph breaks. Words longer than width (URLs) get a line of their own.
func wrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(asciiOnly(s), "\n") {
		line := ""
		for _, w := range strings.Fields(para) {
			switch {
			case line == "":
				line = w
			case len(line)+1+len(w) <= width:
				line += " " + w
			default:
				out = append(out, line)
				line = w
			}
		}
		out = append(out, line)
	}
	return out
}

// ---------- PNG ----------

func genPNG(id string, v map[string]string, o Options) ([]byte, error) {
	img := image.NewRGBA(image.Rect(0, 0, 320, 120))
	for y := 0; y < 120; y++ {
		for x := 0; x < 320; x++ {
			img.Set(x, y, color.RGBA{0xf4, 0xf1, 0xea, 0xff})
		}
	}
	var raw bytes.Buffer
	if err := png.Encode(&raw, img); err != nil {
		return nil, err
	}
	data := raw.Bytes()
	// Insert tEXt chunks right after IHDR (8-byte signature + 25-byte IHDR chunk).
	const afterIHDR = 8 + 25
	var b bytes.Buffer
	b.Write(data[:afterIHDR])
	for _, kv := range [][2]string{
		{"Title", subject(o, linkOf(v["t"]))},
		{"Description", v["a"]},
		{"Comment", v["s"]},
	} {
		writeTextChunk(&b, kv[0], kv[1])
	}
	b.Write(data[afterIHDR:])
	return b.Bytes(), nil
}

// writeTextChunk writes an iTXt chunk (UTF-8, uncompressed).
func writeTextChunk(b *bytes.Buffer, key, val string) {
	var body bytes.Buffer
	body.WriteString(key)
	body.Write([]byte{0, 0, 0}) // separator, compression flag, compression method
	body.WriteByte(0)           // empty language tag
	body.WriteByte(0)           // empty translated keyword
	body.WriteString(val)
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(body.Len()))
	b.Write(n[:])
	typed := append([]byte("iTXt"), body.Bytes()...)
	b.Write(typed)
	binary.BigEndian.PutUint32(n[:], crc32.ChecksumIEEE(typed))
	b.Write(n[:])
}

// ---------- SVG ----------

func genSVG(id string, v map[string]string, o Options) ([]byte, error) {
	lines := wrap(v["t"], 60)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="640" height="%d" viewBox="0 0 640 %d">`+"\n",
		60+24*len(lines), 60+24*len(lines))
	fmt.Fprintf(&b, "  <title>%s</title>\n", htmlEscape(subject(o, "Order status")))
	fmt.Fprintf(&b, "  <desc>%s</desc>\n", htmlEscape(v["a"]))
	b.WriteString("  " + xmlComment(v["h"]) + "\n")
	b.WriteString(`  <rect width="100%" height="100%" fill="#f4f1ea"/>` + "\n")
	for i, l := range lines {
		fmt.Fprintf(&b, `  <text x="24" y="%d" font-family="sans-serif" font-size="16" fill="#222">%s</text>`+"\n", 40+24*i, htmlEscape(l))
	}
	b.WriteString("</svg>\n")
	return []byte(b.String()), nil
}

// xmlComment re-wraps an HTML comment so it is a valid XML comment ("--" is
// not allowed inside one).
func xmlComment(c string) string {
	inner := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(c), "<!--"), "-->")
	for strings.Contains(inner, "--") {
		inner = strings.ReplaceAll(inner, "--", "- -")
	}
	return "<!--" + strings.TrimSuffix(inner, "-") + "-->"
}
