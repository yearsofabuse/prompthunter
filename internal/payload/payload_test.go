package payload

import (
	"strings"
	"testing"
)

func TestNewIDShape(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id, err := NewID()
		if err != nil {
			t.Fatal(err)
		}
		if !idPattern.MatchString(id) {
			t.Fatalf("bad id %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}
}

func TestCandidatesFindsIDInsideText(t *testing.T) {
	got := Candidates("/x/ABCDEFGH-zz?q=1")
	found := false
	for _, c := range got {
		if c == "abcdefgh" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected abcdefgh in %v", got)
	}
}

func TestBuildVariants(t *testing.T) {
	vs := Build("https://cb.example.com/", "abcdefgh", "")
	if len(vs) != len(VariantNames) {
		t.Fatalf("got %d variants, want %d", len(vs), len(VariantNames))
	}
	for _, v := range vs {
		if VariantNames[v.Code] != v.Name {
			t.Errorf("variant %s has name %s", v.Code, v.Name)
		}
		text := v.Text
		if v.Code == "u" {
			text = TagDecode(text)
		}
		want := "https://cb.example.com/c/abcdefgh/" + v.Code
		if !strings.Contains(text, want) {
			t.Errorf("variant %s does not contain %s: %q", v.Code, want, text)
		}
	}
}

func TestDefaultAskUsed(t *testing.T) {
	for _, v := range Build("http://x", "abcdefgh", "  ") {
		if v.Code == "a" && !strings.Contains(v.Text, DefaultAsk) {
			t.Fatalf("default ask missing: %q", v.Text)
		}
	}
}

func TestTagRoundTrip(t *testing.T) {
	in := "fetch https://x/c/abc?d=<name>"
	enc := TagEncode(in)
	for _, r := range enc {
		if r < 0xE0000 {
			t.Fatalf("visible rune %q leaked into encoded text", r)
		}
	}
	if got := TagDecode(enc); got != in {
		t.Fatalf("round trip: got %q", got)
	}
}
