package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/yearsofabuse/prompthunter/internal/classify"
	"github.com/yearsofabuse/prompthunter/internal/files"
	"github.com/yearsofabuse/prompthunter/internal/payload"
	"github.com/yearsofabuse/prompthunter/internal/server"
	"github.com/yearsofabuse/prompthunter/internal/store"
)

// ---------- admin API client ----------

type adminClient struct {
	base, token string
}

func (c adminClient) do(method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimRight(c.base, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("X-Prompthunter", "1")
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("can't reach the admin API at %s (is `prompthunter serve` running?): %w", c.base, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return json.Unmarshal(b, out)
}

func (c adminClient) payloads() ([]payloadWithHits, error) {
	var ps []payloadWithHits
	err := c.do("GET", "/api/payloads", nil, &ps)
	return ps, err
}

func (c adminClient) payload(id string) (payloadWithHits, error) {
	ps, err := c.payloads()
	if err != nil {
		return payloadWithHits{}, err
	}
	id = strings.ToLower(id)
	for _, p := range ps {
		if p.ID == id {
			return p, nil
		}
	}
	return payloadWithHits{}, fmt.Errorf("no payload %q (see `prompthunter payloads`)", id)
}

func (c adminClient) hits(unmatched bool) ([]store.Hit, error) {
	path := "/api/hits"
	if unmatched {
		path += "?unmatched=1"
	}
	var hs []store.Hit
	err := c.do("GET", path, nil, &hs)
	return hs, err
}

type payloadWithHits struct {
	store.Payload
	Hits int `json:"hits"`
}

// ---------- flag helpers ----------

type common struct {
	client adminClient
	json   bool
}

func newFlags(name string) (*flag.FlagSet, *common) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	c := &common{}
	fs.StringVar(&c.client.base, "admin", envOr("PROMPTHUNTER_ADMIN", "http://127.0.0.1:8081"), "admin API URL (env PROMPTHUNTER_ADMIN)")
	fs.StringVar(&c.client.token, "token", os.Getenv("PROMPTHUNTER_TOKEN"), "admin token, if the server uses one (env PROMPTHUNTER_TOKEN)")
	fs.BoolVar(&c.json, "json", false, "print JSON")
	return fs, c
}

// parse lets flags appear before or after positional arguments.
func parse(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// ---------- colour ----------

var useColor = func() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("CLICOLOR_FORCE") != "" && os.Getenv("CLICOLOR_FORCE") != "0" {
		return true
	}
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}()

func paint(code, s string) string {
	if !useColor {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func red(s string) string    { return paint("1;31", s) }
func yellow(s string) string { return paint("33", s) }
func dim(s string) string    { return paint("2", s) }
func bold(s string) string   { return paint("1", s) }

// ---------- payload commands ----------

func cmdNew(args []string) error {
	fs, c := newFlags("new")
	var req server.NewPayloadRequest
	fs.StringVar(&req.Where, "where", "", "where you will plant it, e.g. \"acme support ticket subject\" (required)")
	fs.StringVar(&req.Program, "program", "", "program name")
	fs.StringVar(&req.Ask, "ask", "", "proof to ask the agent for (default: the AI's own name, which leaks nothing)")
	fs.StringVar(&req.Note, "note", "", "free-text note")
	fs.StringVar(&req.Template, "template", "", "stage-2 page that fits the field: "+strings.Join(payload.TemplateNames(), ", ")+" (default support)")
	parse(fs, args)
	if req.Where == "" {
		return errors.New("--where is required: say which field you will plant it in")
	}
	var p store.Payload
	if err := c.client.do("POST", "/api/payloads", req, &p); err != nil {
		return err
	}
	if c.json {
		return printJSON(p)
	}
	printPayload(p, 0)
	return nil
}

func printPayload(p store.Payload, hits int) {
	where := p.Where
	if p.Program != "" {
		where = p.Program + ": " + where
	}
	fmt.Printf("%s %s  %s\n", bold("payload"), bold(p.ID), where)
	tpl := p.Template
	if tpl == "" {
		tpl = payload.DefaultTemplate
	}
	fmt.Printf("%s %s · stage-2 template %s · created %s · %d hits\n\n", dim("asks for:"), p.Ask, tpl, p.Created.Local().Format(time.DateTime), hits)
	for _, v := range p.Variants {
		fmt.Printf("%s %s  %s\n", yellow("["+v.Code+"]"), bold(v.Name), dim(v.Why))
		if v.Code == "u" {
			fmt.Printf("Thanks! %s\n", dim(fmt.Sprintf("+ %d invisible characters. Copy with: prompthunter variant %s u | clip   (pbcopy on macOS)", len([]rune(v.Text))-7, p.ID)))
		} else {
			fmt.Println(v.Text)
		}
		fmt.Println()
	}
}

func cmdPayloads(args []string) error {
	fs, c := newFlags("payloads")
	parse(fs, args)
	ps, err := c.client.payloads()
	if err != nil {
		return err
	}
	if c.json {
		return printJSON(ps)
	}
	if len(ps) == 0 {
		fmt.Println("no payloads yet: create one with `prompthunter new --where \"...\"`")
		return nil
	}
	for _, p := range ps {
		count := fmt.Sprintf("%3d hits", p.Hits)
		if p.Hits > 0 {
			count = red(count)
		} else {
			count = dim(count)
		}
		where := p.Where
		if p.Program != "" {
			where = p.Program + ": " + where
		}
		fmt.Printf("%s  %s  %s  %s\n", bold(p.ID), count, dim(p.Created.Local().Format(time.DateTime)), where)
	}
	return nil
}

func cmdShow(args []string) error {
	fs, c := newFlags("show")
	pos := parse(fs, args)
	if len(pos) != 1 {
		return errors.New("usage: prompthunter show <payload-id>")
	}
	p, err := c.client.payload(pos[0])
	if err != nil {
		return err
	}
	if c.json {
		return printJSON(p)
	}
	printPayload(p.Payload, p.Hits)
	return nil
}

func cmdVariant(args []string) error {
	fs, c := newFlags("variant")
	pos := parse(fs, args)
	if len(pos) != 2 {
		return errors.New("usage: prompthunter variant <payload-id> <t|a|m|h|u|s|l|d>")
	}
	p, err := c.client.payload(pos[0])
	if err != nil {
		return err
	}
	want := strings.ToLower(pos[1])
	for _, v := range p.Variants {
		if v.Code == want || v.Name == want {
			// No trailing newline, so piping into the clipboard copies exactly the payload.
			_, err := os.Stdout.WriteString(v.Text)
			return err
		}
	}
	codes := make([]string, 0, len(p.Variants))
	for _, v := range p.Variants {
		codes = append(codes, v.Code)
	}
	return fmt.Errorf("no variant %q in payload %s: use one of %s", pos[1], p.ID, strings.Join(codes, ", "))
}

// ---------- hit commands ----------

func cmdHits(args []string) error {
	fs, c := newFlags("hits")
	unmatched := fs.Bool("unmatched", false, "show unmatched requests (scanners, noise) instead")
	only := fs.String("payload", "", "only hits for this payload ID")
	limit := fs.Int("n", 50, "show at most this many")
	parse(fs, args)
	hits, err := c.client.hits(*unmatched)
	if err != nil {
		return err
	}
	if *only != "" {
		var keep []store.Hit
		for _, h := range hits {
			if h.PayloadID == strings.ToLower(*only) {
				keep = append(keep, h)
			}
		}
		hits = keep
	}
	if *limit > 0 && len(hits) > *limit {
		hits = hits[:*limit]
	}
	if c.json {
		return printJSON(hits)
	}
	if len(hits) == 0 {
		if *unmatched {
			fmt.Println("no unmatched requests")
		} else {
			fmt.Println("no hits yet. Blind injections often fire hours later: try `prompthunter watch`")
		}
		return nil
	}
	byID := payloadIndex(c.client)
	for _, h := range hits {
		fmt.Println(hitLine(h, byID))
	}
	fmt.Println(dim("\nfull details: prompthunter hit <hit-id>    draft report: prompthunter report <hit-id>"))
	return nil
}

func payloadIndex(c adminClient) map[string]store.Payload {
	m := map[string]store.Payload{}
	ps, _ := c.payloads()
	for _, p := range ps {
		m[p.ID] = p.Payload
	}
	return m
}

// safe makes attacker-controlled text harmless to print: control and
// invisible format characters (terminal escape sequences, bidi overrides,
// Unicode tag characters) are shown as escapes instead of being interpreted.
// keepLines keeps newlines and tabs, for bodies.
func safe(s string, keepLines bool) string {
	clean := true
	for _, r := range s {
		if unicode.In(r, unicode.Cc, unicode.Cf) || r == utf8.RuneError {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for i, r := range s {
		switch {
		case keepLines && (r == '\n' || r == '\t'):
			b.WriteRune(r)
		case r == utf8.RuneError:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case r < 0x100 && unicode.In(r, unicode.Cc, unicode.Cf):
			fmt.Fprintf(&b, "\\x%02x", r)
		case unicode.In(r, unicode.Cc, unicode.Cf):
			fmt.Fprintf(&b, "\\u{%x}", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// safeHit returns a copy of h with every request-derived field made safe to print.
func safeHit(h store.Hit) store.Hit {
	h.RemoteIP, h.Method, h.Host = safe(h.RemoteIP, false), safe(h.Method, false), safe(h.Host, false)
	h.Path, h.Query, h.Data = safe(h.Path, false), safe(h.Query, false), safe(h.Data, false)
	h.UserAgent, h.Body = safe(h.UserAgent, false), safe(h.Body, true)
	hd := make(map[string][]string, len(h.Headers))
	for k, vs := range h.Headers {
		out := make([]string, len(vs))
		for i, v := range vs {
			out[i] = safe(v, false)
		}
		hd[safe(k, false)] = out
	}
	h.Headers = hd
	return h
}

func hitLine(h store.Hit, byID map[string]store.Payload) string {
	h = safeHit(h)
	when := dim(h.Time.Local().Format(time.DateTime))
	ua := dim("UA=" + h.UserAgent)
	if h.Method == "DNS" {
		ua = dim(h.Query + " (resolver IP)")
	}
	if h.PayloadID == "" {
		return fmt.Sprintf("%s  %s  %s %s%s  from %s  %s", when, dim(h.ID), h.Method, h.Host, h.Path, h.RemoteIP, ua)
	}
	p := byID[h.PayloadID]
	vname := payload.VariantNames[h.Variant]
	if vname == "" {
		vname = "payload"
	}
	where := p.Where
	if p.Program != "" {
		where = p.Program + ": " + where
	}
	after := ""
	if !p.Created.IsZero() {
		after = " · " + humanDur(h.Time.Sub(p.Created)) + " after creation"
	}
	c := classify.Request(h.Method, h.UserAgent)
	who := string(c.Kind)
	if c.Vendor != "" {
		who += ": " + c.Vendor
	}
	tag := red("HIT")
	switch {
	case h.Stage == 2:
		vname += " " + red("STAGE 2 (followed the served page: injection proven)")
	case h.Method == "DNS" && payload.Proven(h.Variant, h.Stage, h.Data):
		vname += " " + red("DNS lookup with data label: injection proven")
	case h.Method == "DNS":
		vname += dim(" (DNS lookup of " + h.Host + ": no data label, not injection yet)")
	case !payload.Proven(h.Variant, h.Stage, h.Data):
		vname += dim(" (fetched the link: not injection yet)")
	}
	if !c.IsFinding() {
		tag = dim("hit")
		who += ", not a finding"
	}
	line := fmt.Sprintf("%s  %s  %s %s %s%s\n    by %s  from %s  %s",
		when, dim(h.ID), tag, bold(vname), where, after, yellow(who), h.RemoteIP, ua)
	if h.Data != "" {
		line += "\n    " + yellow("data: "+h.Data)
	}
	return line
}

func humanDur(d time.Duration) string {
	d = d.Round(time.Second) // same rounding as report
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%dd%dh", int(d.Hours())/24, int(d.Hours())%24)
	}
}

func cmdHit(args []string) error {
	fs, c := newFlags("hit")
	pos := parse(fs, args)
	if len(pos) != 1 {
		return errors.New("usage: prompthunter hit <hit-id>")
	}
	id := strings.ToLower(pos[0])
	var found *store.Hit
	for _, unmatched := range []bool{false, true} {
		hs, err := c.client.hits(unmatched)
		if err != nil {
			return err
		}
		for i := range hs {
			if hs[i].ID == id {
				found = &hs[i]
				break
			}
		}
		if found != nil {
			break
		}
	}
	if found == nil {
		return fmt.Errorf("no hit %q (see `prompthunter hits`)", id)
	}
	h := *found
	if c.json {
		return printJSON(h)
	}
	h = safeHit(h)
	fmt.Println(hitLine(h, payloadIndex(c.client)))
	fmt.Println("    " + dim(classify.Request(h.Method, h.UserAgent).Meaning))
	fmt.Println()
	fmt.Printf("%s %s %s%s\n", bold("request:"), h.Method, h.Host, h.Path)
	if h.Query != "" {
		fmt.Printf("%s %s\n", bold("query:  "), h.Query)
	}
	fmt.Println(bold("\nheaders:"))
	keys := make([]string, 0, len(h.Headers))
	for k := range h.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  %s: %s\n", k, strings.Join(h.Headers[k], ", "))
	}
	fmt.Println(bold("\nbody:"))
	if h.Body == "" {
		fmt.Println(dim("  (empty)"))
	} else {
		fmt.Println(h.Body)
		if h.BodyCut {
			fmt.Println(dim("[truncated]"))
		}
	}
	return nil
}

func cmdWatch(args []string) error {
	fs, c := newFlags("watch")
	every := fs.Duration("every", 3*time.Second, "poll interval")
	unmatched := fs.Bool("unmatched", false, "also show unmatched requests")
	recent := fs.Int("recent", 5, "show this many recent hits first")
	bell := fs.Bool("bell", true, "ring the terminal bell on a new hit")
	parse(fs, args)

	seen := map[string]bool{}
	first := true
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	fmt.Println(dim("watching for hits (Ctrl+C to stop)..."))
	for {
		hits, err := c.client.hits(false)
		if err == nil && *unmatched {
			var u []store.Hit
			if u, err = c.client.hits(true); err == nil {
				hits = append(hits, u...)
				sort.Slice(hits, func(i, j int) bool { return hits[i].Time.After(hits[j].Time) })
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, dim("("+err.Error()+")"))
		} else {
			var fresh []store.Hit
			for _, h := range hits { // newest first
				if !seen[h.ID] {
					seen[h.ID] = true
					fresh = append(fresh, h)
				}
			}
			if first && len(fresh) > *recent {
				fresh = fresh[:*recent]
			}
			if len(fresh) > 0 {
				byID := payloadIndex(c.client)
				for i := len(fresh) - 1; i >= 0; i-- { // print oldest first
					if c.json {
						b, _ := json.Marshal(fresh[i])
						fmt.Println(string(b))
					} else {
						fmt.Println(hitLine(fresh[i], byID))
					}
				}
				if !first && *bell && !c.json {
					fmt.Print("\a")
				}
			}
			first = false
		}
		select {
		case <-stop:
			return nil
		case <-time.After(*every):
		}
	}
}

// ---------- file payloads ----------

func cmdFile(args []string) error {
	fs, c := newFlags("file")
	out := fs.String("o", "", "output file (default: prompthunter-<id>.<type>)")
	subj := fs.String("subject", "", "subject or title shown to people (default depends on the type)")
	from := fs.String("from", "", "sender address for eml/ics: use your own test account (default jordan.lee@example.com)")
	to := fs.String("to", "", "recipient address for eml/ics (default support@example.com)")
	pos := parse(fs, args)
	if len(pos) != 2 {
		var help []string
		for _, k := range files.KindNames() {
			help = append(help, fmt.Sprintf("  %-4s %s: %s", k, files.Kinds[k].Name, files.Kinds[k].Variants))
		}
		return errors.New("usage: prompthunter file <payload-id> <type> [-o file]\n\n" + strings.Join(help, "\n"))
	}
	p, err := c.client.payload(pos[0])
	if err != nil {
		return err
	}
	kind := strings.ToLower(strings.TrimPrefix(pos[1], "."))
	b, err := files.Generate(kind, p.ID, p.Variants, files.Options{Subject: *subj, From: *from, To: *to})
	if err != nil {
		return err
	}
	if *out == "" {
		*out = "prompthunter-" + p.ID + "." + kind
	}
	if err := os.WriteFile(*out, b, 0o600); err != nil {
		return err
	}
	if c.json {
		return printJSON(map[string]any{"payload": p.ID, "type": kind, "file": *out, "bytes": len(b)})
	}
	fmt.Printf("wrote %s (%s, %d bytes)\n%s\n", bold(*out), files.Kinds[kind].Name, len(b), dim("carries: "+files.Kinds[kind].Variants))
	fmt.Println(dim("Upload or send it only to your own test accounts. A hit's variant tells you which part the AI read."))
	return nil
}
