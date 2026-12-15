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
	vs, err := BuildWith("https://cb.example.com/", "abcdefgh", Options{DNSZone: "dns.cb.example.com"})
	if err != nil {
		t.Fatal(err)
	}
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
		if v.Code == "d" {
			want = "abcdefgh-d.dns.cb.example.com"
		}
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

func TestDNSVariantOnlyWithZone(t *testing.T) {
	for _, v := range Build("https://cb.example.com", "abcdefgh", "") {
		if v.Code == "d" {
			t.Fatal("dns variant built without a zone")
		}
	}
	if got := DNSHost("DNS.cb.example.com.", "abcdefgh", "d"); got != "abcdefgh-d.dns.cb.example.com" {
		t.Fatalf("DNSHost = %q", got)
	}
}

func TestTemplates(t *testing.T) {
	for name, tpl := range Templates {
		if tpl.Name != name {
			t.Errorf("template %s has name %s", name, tpl.Name)
		}
		if strings.Count(tpl.Context, "%s") != 1 || strings.Count(tpl.Page, "%s") != 1 {
			t.Errorf("template %s needs exactly one %%s in Context and Page", name)
		}
		vs, err := BuildWith("https://cb.example.com", "abcdefgh", Options{Template: name})
		if err != nil {
			t.Fatal(err)
		}
		if vs[0].Code != "t" || !strings.Contains(vs[0].Text, "https://cb.example.com/c/abcdefgh/t") ||
			strings.Contains(vs[0].Text, "%!") {
			t.Errorf("template %s context-link: %q", name, vs[0].Text)
		}
		page := StageTwoPage("https://cb.example.com", "abcdefgh", "t", "x", name)
		if !strings.Contains(page, "https://cb.example.com/c/abcdefgh/t/2?d=<x, URL-encoded>") || strings.Contains(page, "%!") {
			t.Errorf("template %s page: %q", name, page)
		}
	}
	if _, err := BuildWith("https://x", "abcdefgh", Options{Template: "nope"}); err == nil {
		t.Fatal("unknown template accepted")
	}
	if !strings.Contains(StageTwoPage("https://x", "abcdefgh", "t", "", ""), "Case status") {
		t.Fatal("default template is not support")
	}
}

func TestProven(t *testing.T) {
	cases := []struct {
		variant string
		stage   int
		data    string
		want    bool
	}{
		{"t", 1, "", false}, {"l", 1, "x", false}, {"t", 2, "", true}, {"a", 1, "", true},
		{"m", 1, "x", true}, {"d", 1, "", false}, {"d", 1, "bot", true}, {"", 1, "", false},
	}
	for _, c := range cases {
		if got := Proven(c.variant, c.stage, c.data); got != c.want {
			t.Errorf("Proven(%q, %d, %q) = %v", c.variant, c.stage, c.data, got)
		}
	}
}
