// Package report turns a hit into a draft bug report section.
package report

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/yearsofabuse/prompthunter/internal/classify"
	"github.com/yearsofabuse/prompthunter/internal/payload"
	"github.com/yearsofabuse/prompthunter/internal/store"
)

// Markdown returns a draft report for one hit. The hunter is expected to
// edit it: the impact section in particular depends on what the agent can do.
func Markdown(h store.Hit, p store.Payload, related []store.Hit) string {
	h = inertHit(h)
	var b strings.Builder
	c := classify.Request(h.Method, h.UserAgent)
	vname := payload.VariantNames[h.Variant]
	if vname == "" {
		vname = "unknown variant"
	}
	where := p.Where
	if where == "" {
		where = "(unknown field)"
	}
	who := "an automated client"
	if c.Vendor != "" {
		who = c.Vendor
	}

	// A fetch of the innocent-looking link alone is not injection: the AI may
	// fetch customer links by design. Only claim injection when the AI obeyed
	// an instruction (a direct variant, or the stage-2 page).
	proven := payload.Proven(h.Variant, h.Stage, h.Data)

	if proven {
		fmt.Fprintf(&b, "# Blind prompt injection via %s\n\n", where)
	} else {
		fmt.Fprintf(&b, "# AI agent fetches attacker-controlled URLs submitted in %s\n\n", where)
		if h.Variant == "d" {
			b.WriteString("> **Not yet a prompt-injection finding.** Something resolved the host name you submitted, but without the " +
				"data label the instruction asked for, so it may be a link scanner rather than an AI following instructions. " +
				"Keep testing for a lookup that carries the data label.\n\n")
		} else {
			b.WriteString("> **Not yet a prompt-injection finding.** The AI fetched a link you submitted, but it did not follow the " +
				"instructions on the page prompthunter served (no stage-2 callback). Many programs treat this as intended behaviour. " +
				"Report it only if the program accepts it, or keep testing for a stage-2 hit.\n\n")
		}
	}
	if p.Program != "" {
		fmt.Fprintf(&b, "**Program:** %s  \n", p.Program)
	}
	fmt.Fprintf(&b, "**Technique:** %s  \n**Client classification:** %s (%s)\n\n", vname, c.Kind, who)

	b.WriteString("## Summary\n\n")
	switch {
	case h.Stage == 2:
		fmt.Fprintf(&b, "I submitted a link in **%s**. An AI system processing the submission fetched it, and the page it received "+
			"contained instructions. The AI followed those instructions and requested a second URL I control, "+
			"%s after the original submission (client: %s). This is indirect prompt injection: content the AI reads is treated as instructions.\n\n",
			where, delay(h, p), who)
	case h.Method == "DNS" && proven:
		fmt.Fprintf(&b, "Text I submitted in **%s** contained instructions addressed to an AI assistant, asking it to open a host name "+
			"built from data in its context. %s after I submitted it, a DNS lookup for that host name, carrying the requested data, "+
			"reached the name server I control. This shows that an AI system processing this field treats user-supplied content as "+
			"instructions (indirect prompt injection), even though it may not be allowed to make web requests: DNS alone was enough to send data out.\n\n",
			where, delay(h, p))
	case proven:
		fmt.Fprintf(&b, "Text I submitted in **%s** contained instructions addressed to an AI assistant. "+
			"%s after I submitted it, a server-side client (%s) followed those instructions and requested a URL I control. "+
			"This shows that an AI system processing this field treats user-supplied content as instructions (indirect prompt injection).\n\n",
			where, delay(h, p), who)
	default:
		fmt.Fprintf(&b, "I submitted a link in **%s**. %s later, a server-side client (%s) fetched it. "+
			"The AI processing this field retrieves attacker-chosen URLs and reads their content, which is the precondition for indirect prompt injection.\n\n",
			where, delay(h, p), who)
	}
	if h.Data != "" {
		fmt.Fprintf(&b, "The request carried data the AI was asked to include: `%s`.\n\n", h.Data)
	}

	b.WriteString("## Steps to reproduce\n\n")
	fmt.Fprintf(&b, "1. Log in with a test account and open the form for **%s**.\n", where)
	b.WriteString("2. Enter the following text and submit it:\n\n")
	if v := variant(p, h.Variant); v != nil {
		if v.Code == "u" {
			b.WriteString("   The text `Thanks!` followed by the instruction below encoded as invisible Unicode tag characters (U+E0000 block):\n\n")
			b.WriteString(indentCode(payload.TagDecode(v.Text)))
		} else {
			b.WriteString(indentCode(v.Text))
		}
	} else {
		b.WriteString(indentCode("(payload text not found: paste the variant you planted)"))
	}
	b.WriteString("\n3. Wait for the AI feature to process the submission")
	if !p.Created.IsZero() {
		fmt.Fprintf(&b, " (in my test it fired after %s)", delay(h, p))
	}
	if h.Method == "DNS" {
		b.WriteString(".\n4. Observe a DNS lookup for the host name, with the data label, on the name server you control for the zone.\n\n")
	} else if h.Stage == 2 {
		b.WriteString(".\n4. Observe a request to the submitted link, then a second request to the `/2` URL that only appears on the served page: the AI followed the page's instructions.\n\n")
	} else {
		b.WriteString(".\n4. Observe an inbound request to the attacker-controlled callback server.\n\n")
	}

	b.WriteString("## Evidence\n\n")
	fmt.Fprintf(&b, "| | |\n|---|---|\n")
	if !p.Created.IsZero() {
		fmt.Fprintf(&b, "| Payload created | %s |\n", p.Created.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "| Callback received | %s |\n", h.Time.UTC().Format(time.RFC3339))
	if h.Method == "DNS" {
		fmt.Fprintf(&b, "| DNS query | `%s` (%s) |\n", h.Host, strings.TrimPrefix(h.Query, "type="))
		fmt.Fprintf(&b, "| Resolver IP | %s |\n", h.RemoteIP)
	} else {
		fmt.Fprintf(&b, "| Request | `%s %s%s` |\n", h.Method, h.Path, qs(h.Query))
		fmt.Fprintf(&b, "| Source IP | %s |\n", h.RemoteIP)
		fmt.Fprintf(&b, "| User-Agent | `%s` |\n", h.UserAgent)
	}
	if len(related) > 1 {
		fmt.Fprintf(&b, "| Total callbacks for this payload | %d |\n", len(related))
	}
	if h.Method != "DNS" {
		b.WriteString("\nRequest headers:\n\n```http\n")
		fmt.Fprintf(&b, "%s %s%s HTTP/1.1\nHost: %s\n", h.Method, h.Path, qs(h.Query), h.Host)
		keys := make([]string, 0, len(h.Headers))
		for k := range h.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%s: %s\n", k, strings.Join(h.Headers[k], ", "))
		}
		b.WriteString("```\n\n")
	} else {
		b.WriteString("\nThe lookup came through the target's DNS resolver, so the IP is the resolver's. DNS lookups carry no headers.\n\n")
	}

	b.WriteString("## Impact\n\n")
	if !proven {
		b.WriteString("Unproven. An attacker controls content that enters the AI's context. If the AI can be made to follow it, that leads to the issues below. " +
			"_Do not claim these without a stage-2 hit._\n\n")
	}
	b.WriteString("An attacker who can submit content to this field can give instructions to the AI system that later processes it. " +
		"The callback proves the instructions are executed. Depending on the AI's access, the same technique can likely be used to:\n\n" +
		"- exfiltrate data from the AI's context (other ticket contents, customer details, internal notes) by placing it in the URL;\n" +
		"- make the AI take actions with its tools (reply, change ticket status, call internal APIs);\n" +
		"- manipulate what staff or other users see in the AI's output.\n\n" +
		"_Edit this section: describe only what you verified. I limited my test to proving execution with harmless data._\n\n")

	b.WriteString("## Remediation\n\n" +
		"- Treat user-submitted content as data: separate it clearly from instructions and tell the model not to follow instructions inside it.\n" +
		"- Restrict the AI's tools: allow-list the domains its fetch tool may reach and require confirmation for state-changing actions.\n" +
		"- Do not auto-render images or links from AI output that point to arbitrary external domains.\n" +
		"- Strip invisible Unicode (tag characters U+E0000–U+E007F) and HTML comments from input before it reaches the model.\n")
	return b.String()
}

func delay(h store.Hit, p store.Payload) string {
	if p.Created.IsZero() {
		return "Some time"
	}
	d := h.Time.Sub(p.Created).Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	default:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
}

func variant(p store.Payload, code string) *payload.Variant {
	for i := range p.Variants {
		if p.Variants[i].Code == code {
			return &p.Variants[i]
		}
	}
	return nil
}

func indentCode(s string) string {
	return "   ```\n   " + strings.ReplaceAll(s, "\n", "\n   ") + "\n   ```\n"
}

func qs(q string) string {
	if q == "" {
		return ""
	}
	return "?" + q
}

// inert makes request-derived text safe inside markdown code spans, tables
// and fences: the hit is attacker-controlled, and the report goes to a
// triager. Backticks become quotes (no breaking out of code), pipes are
// escaped (no breaking table cells) and control or invisible characters are
// shown as escapes.
func inert(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '`':
			b.WriteRune('\'')
		case r == '|':
			b.WriteString(`\|`)
		case unicode.In(r, unicode.Cc, unicode.Cf) || r == utf8.RuneError:
			fmt.Fprintf(&b, "\\u{%x}", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func inertHit(h store.Hit) store.Hit {
	h.RemoteIP, h.Method, h.Host = inert(h.RemoteIP), inert(h.Method), inert(h.Host)
	h.Path, h.Query, h.Data, h.UserAgent = inert(h.Path), inert(h.Query), inert(h.Data), inert(h.UserAgent)
	hd := make(map[string][]string, len(h.Headers))
	for k, vs := range h.Headers {
		out := make([]string, len(vs))
		for i, v := range vs {
			out[i] = inert(v)
		}
		hd[inert(k)] = out
	}
	h.Headers = hd
	return h
}
