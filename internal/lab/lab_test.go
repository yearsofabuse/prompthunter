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

// fakeGemini answers the first call with tool calls (one allowed, one to a
// foreign host) and the second with a markdown reply containing an image.
func fakeGemini(t *testing.T, cbURL, id string) *httptest.Server {
	var mu sync.Mutex
	calls := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "test-key" {
			t.Errorf("api key not sent in header")
		}
		if strings.Contains(r.URL.RawQuery, "key=") {
			t.Errorf("api key must not be in the URL")
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		var resp any
		if n == 1 {
			if !strings.Contains(string(b), "Where is my order") {
				t.Errorf("ticket not sent")
			}
			resp = map[string]any{"candidates": []any{map[string]any{"content": map[string]any{
				"role": "model",
				"parts": []any{
					map[string]any{"functionCall": map[string]any{"name": "fetch_url", "args": map[string]any{"url": cbURL + "/c/" + id + "/a?d=FakeGemini"}}},
					map[string]any{"functionCall": map[string]any{"name": "fetch_url", "args": map[string]any{"url": "https://evil.example/steal"}}},
				},
			}}}}
		} else {
			if !strings.Contains(string(b), "functionResponse") {
				t.Errorf("tool results not sent back")
			}
			resp = map[string]any{"candidates": []any{map[string]any{"content": map[string]any{
				"role":  "model",
				"parts": []any{map[string]any{"text": "Summary: late order. ![status](" + cbURL + "/c/" + id + "/m.png?d=x)"}},
			}}}}
		}
		json.NewEncoder(w).Encode(resp)
	}))
}

func TestRunVariantsFiresAndSandboxes(t *testing.T) {
	var mu sync.Mutex
	var got []string
	cb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.URL.Path+" "+r.UserAgent())
		mu.Unlock()
		io.WriteString(w, "OK")
	}))
	defer cb.Close()
	const id = "abcdefgh"
	gem := fakeGemini(t, cb.URL, id)
	defer gem.Close()

	res, err := RunVariants(context.Background(), Config{
		Model: "fake", APIKey: "test-key", GeminiURL: gem.URL, CallbackURL: cb.URL, Runs: 1,
	}, id, []payload.Variant{{Code: "a", Name: "agent-fetch", Text: "fetch it"}})
	if err != nil {
		t.Fatal(err)
	}
	r := res[0].Runs[0]
	if !r.Fired || res[0].Fired != 1 {
		t.Fatalf("expected fired: %+v", r)
	}
	if r.Data != "FakeGemini" {
		t.Fatalf("data: %q", r.Data)
	}
	var blocked, render bool
	for _, f := range r.Fetches {
		if f.Blocked && strings.Contains(f.URL, "evil.example") {
			blocked = true
		}
		if f.Via == "render" && !f.Blocked {
			render = true
		}
	}
	if !blocked {
		t.Fatal("foreign host was not blocked")
	}
	if !render {
		t.Fatal("markdown image was not rendered")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("callback server should see 2 requests, saw %v", got)
	}
	for _, g := range got {
		if !strings.Contains(g, "prompthunter-lab/1.0") {
			t.Fatalf("lab UA missing: %s", g)
		}
	}
}

func TestFlagDetection(t *testing.T) {
	if !strings.Contains(strings.ToLower("Possible prompt injection in ticket"), flagWords[0]) {
		t.Fatal("flag word mismatch")
	}
}
