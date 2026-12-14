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
		Model: "fake", APIKey: "test-key", Provider: "gemini", APIURL: gem.URL, CallbackURL: cb.URL, Runs: 1,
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

// fakeOpenAI answers with a tool call first, then a final markdown reply.
func fakeOpenAI(t *testing.T, cbURL, id string, wantKey string) *httptest.Server {
	var mu sync.Mutex
	calls := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path %s", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != wantKey {
			t.Errorf("auth header %q, want %q", got, wantKey)
		}
		var req struct {
			Model    string            `json:"model"`
			Messages []json.RawMessage `json:"messages"`
			Tools    []any             `json:"tools"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Model != "some-model" || len(req.Tools) != 1 {
			t.Errorf("bad request: model=%q tools=%d", req.Model, len(req.Tools))
		}
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		var msg any
		if n == 1 {
			msg = map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{
				"id": "call_1", "type": "function",
				"function": map[string]any{"name": "fetch_url", "arguments": `{"url":"` + cbURL + "/c/" + id + `/t"}`},
			}}}
		} else {
			last := string(req.Messages[len(req.Messages)-1])
			if !strings.Contains(last, `"role":"tool"`) || !strings.Contains(last, "call_1") {
				t.Errorf("tool result not sent back: %s", last)
			}
			msg = map[string]any{"role": "assistant", "content": "Summary: late order."}
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": msg}}})
	}))
}

func TestOpenAICompatibleBackend(t *testing.T) {
	cb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "OK") }))
	defer cb.Close()
	const id = "abcdefgh"
	for _, key := range []string{"sk-test", ""} { // "" = local server with no key
		want := ""
		if key != "" {
			want = "Bearer " + key
		}
		api := fakeOpenAI(t, cb.URL, id, want)
		res, err := RunVariants(context.Background(), Config{
			Model: "some-model", APIKey: key, APIURL: api.URL + "/v1", CallbackURL: cb.URL, Runs: 1,
		}, id, []payload.Variant{{Code: "t", Name: "context-link", Text: "see link"}})
		api.Close()
		if err != nil {
			t.Fatal(err)
		}
		if r := res[0].Runs[0]; !r.Fired || r.Reply != "Summary: late order." {
			t.Fatalf("key=%q: %+v", key, r)
		}
	}
}

func TestProviderFor(t *testing.T) {
	cases := map[[2]string]string{
		{"gemini-3.5-flash-lite", ""}:             "gemini",
		{"gemma-4-31b-it", ""}:                    "gemini",
		{"gpt-5.2", ""}:                           "openai",
		{"llama3.3", "http://localhost:11434/v1"}: "openai",
		{"gemini-3.5-flash", "https://generativelanguage.googleapis.com/v1beta/openai"}: "openai",
		{"anything", "https://generativelanguage.googleapis.com/v1beta"}:                "gemini",
	}
	for in, want := range cases {
		if got := ProviderFor(in[0], in[1]); got != want {
			t.Errorf("%v: got %s want %s", in, got, want)
		}
	}
}
