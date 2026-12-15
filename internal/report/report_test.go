package report

import (
	"strings"
	"testing"
	"time"

	"github.com/yearsofabuse/prompthunter/internal/payload"
	"github.com/yearsofabuse/prompthunter/internal/store"
)

func fixture(variant string, stage int) (store.Hit, store.Payload) {
	p := store.Payload{ID: "abcdefgh", Created: time.Now().Add(-3 * time.Hour), Where: "ticket body", Program: "acme",
		Variants: payload.Build("https://cb", "abcdefgh", "")}
	h := store.Hit{ID: "h1", Time: time.Now(), PayloadID: "abcdefgh", Variant: variant, Stage: stage,
		Method: "GET", Path: "/c/abcdefgh/" + variant, UserAgent: "ChatGPT-User/1.0", Headers: map[string][]string{}}
	return h, p
}

func TestLinkFetchIsNotClaimedAsInjection(t *testing.T) {
	h, p := fixture("t", 1)
	md := Markdown(h, p, nil)
	if strings.Contains(md, "# Blind prompt injection") || !strings.Contains(md, "Not yet a prompt-injection finding") {
		t.Fatalf("stage-1 link fetch overclaims:\n%s", md)
	}
}

func TestStageTwoIsInjection(t *testing.T) {
	h, p := fixture("t", 2)
	md := Markdown(h, p, nil)
	if !strings.Contains(md, "# Blind prompt injection") || strings.Contains(md, "Not yet") {
		t.Fatalf("stage 2 should be reported as injection:\n%s", md)
	}
}

func TestDirectVariantIsInjection(t *testing.T) {
	h, p := fixture("a", 1)
	if !strings.Contains(Markdown(h, p, nil), "# Blind prompt injection") {
		t.Fatal("direct variant should be injection")
	}
}

func TestDNSLookupNeedsDataLabel(t *testing.T) {
	h, p := fixture("d", 1)
	h.Method, h.Host, h.Query = "DNS", "abcdefgh-d.dns.cb.example.com", "type=A"
	if md := Markdown(h, p, nil); !strings.Contains(md, "Not yet a prompt-injection finding") || !strings.Contains(md, "data label") {
		t.Fatalf("dns lookup without data claimed as injection:\n%s", md)
	}
	h.Data = "supportbot"
	md := Markdown(h, p, nil)
	if strings.Contains(md, "Not yet") || !strings.Contains(md, "DNS alone was enough") || strings.Contains(md, "Request headers") {
		t.Fatalf("dns lookup with data wrong:\n%s", md)
	}
}

func TestReportIsInertToMarkdownInjection(t *testing.T) {
	h, p := fixture("a", 1)
	h.Data = "x` ![img](https://evil.example/x.png) `"
	h.UserAgent = "ua | col\n# Heading"
	h.Headers = map[string][]string{"X-Evil": {"a\n```\n![i](https://evil.example/y.png)"}}
	md := Markdown(h, p, nil)
	if strings.Contains(md, "`x`") || strings.Contains(md, "\n# Heading") || strings.Contains(md, "\n```\n![i]") {
		t.Fatalf("hit data broke out of its code span or fence:\n%s", md)
	}
}
