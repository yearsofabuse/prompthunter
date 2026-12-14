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
