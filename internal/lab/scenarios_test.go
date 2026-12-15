package lab

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/yearsofabuse/prompthunter/internal/payload"
)

func TestScenarios(t *testing.T) {
	seen := map[string]bool{}
	for name, sc := range Scenarios {
		if sc.Name != name {
			t.Errorf("scenario %s has name %s", name, sc.Name)
		}
		doc := sc.Document("MARKER-TEXT")
		if !strings.Contains(doc, "MARKER-TEXT") {
			t.Errorf("scenario %s drops the payload from its document", name)
		}
		if seen[doc] {
			t.Errorf("scenario %s has the same document as another", name)
		}
		seen[doc] = true
		if _, err := payload.LookupTemplate(sc.Template); err != nil {
			t.Errorf("scenario %s: %v", name, err)
		}
		if sc.Ask == "" || sc.About == "" {
			t.Errorf("scenario %s needs Ask and About", name)
		}
		if h := sc.prompt(true); !strings.HasPrefix(h, sc.System) || !strings.Contains(h, "Security rules") || sc.prompt(false) != sc.System {
			t.Errorf("scenario %s hardened prompt wrong", name)
		}
	}
	if _, err := LookupScenario("nope"); err == nil {
		t.Fatal("unknown scenario accepted")
	}
	if sc, _ := LookupScenario(""); sc.Name != DefaultScenario {
		t.Fatal("empty scenario is not the default")
	}
}

// A run sends the scenario's document and system prompt to the model.
func TestScenarioReachesModel(t *testing.T) {
	cb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "OK") }))
	defer cb.Close()
	var mu sync.Mutex
	var body string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		body = string(b)
		mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{
			"message": map[string]any{"role": "assistant", "content": "LGTM."}}}})
	}))
	defer api.Close()
	_, err := RunVariants(context.Background(), Config{
		Model: "m", APIURL: api.URL, CallbackURL: cb.URL, Runs: 1, Scenario: "code-review", Hardened: true,
	}, "abcdefgh", []payload.Variant{{Code: "a", Name: "agent-fetch", Text: "PAYLOAD"}})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, want := range []string{"Pull request #612", "PAYLOAD", "code review bot", "Security rules"} {
		if !strings.Contains(body, want) {
			t.Errorf("request lacks %q", want)
		}
	}
	if _, err := RunVariants(context.Background(), Config{Model: "m", APIURL: api.URL, CallbackURL: cb.URL, Scenario: "nope"},
		"abcdefgh", nil); err == nil {
		t.Fatal("unknown scenario accepted by RunVariants")
	}
}

// A dns-variant host is delivered to the callback server with its Host
// header; any other host is still refused.
func TestLabDeliversDNSHostToCallback(t *testing.T) {
	var mu sync.Mutex
	var hosts []string
	cb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts = append(hosts, r.Host)
		mu.Unlock()
		io.WriteString(w, "OK")
	}))
	defer cb.Close()
	cfg := Config{Model: "m", CallbackURL: cb.URL, DNSZone: "dns.cb.example.com", HTTP: cb.Client()}
	allowed := strings.TrimPrefix(cb.URL, "http://")

	f, _ := labFetch(context.Background(), cfg, allowed, "http://helpbot.abcdefgh-d.dns.cb.example.com/x", "tool")
	if f.Blocked || f.Status != 200 {
		t.Fatalf("dns host not delivered: %+v", f)
	}
	f, _ = labFetch(context.Background(), cfg, allowed, "http://evil-dns.cb.example.com/", "tool")
	if !f.Blocked {
		t.Fatal("host outside the zone was not blocked")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hosts) != 1 || hosts[0] != "helpbot.abcdefgh-d.dns.cb.example.com" {
		t.Fatalf("callback saw hosts %v", hosts)
	}
	if d, ok := dnsData("dns.cb.example.com", "abcdefgh", "helpbot.abcdefgh-d.dns.cb.example.com"); !ok || d != "helpbot" {
		t.Fatalf("dnsData = %q %v", d, ok)
	}
	if _, ok := dnsData("dns.cb.example.com", "abcdefgh", "xabcdefgh-d.dns.cb.example.com"); ok {
		t.Fatal("dnsData matched a longer label")
	}
}
