package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yearsofabuse/prompthunter/internal/store"
)

func newTest(t *testing.T, cfg Config) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://cb.example.com"
	}
	cfg.Logger = log.New(io.Discard, "", 0)
	return New(cfg, st), st
}

func createPayload(t *testing.T, s *Server) store.Payload {
	t.Helper()
	req := httptest.NewRequest("POST", "http://127.0.0.1:8081/api/payloads",
		strings.NewReader(`{"program":"acme","where":"ticket subject"}`))
	req.Header.Set("X-Prompthunter", "1")
	rec := httptest.NewRecorder()
	s.Admin().ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var p store.Payload
	json.Unmarshal(rec.Body.Bytes(), &p)
	return p
}

func TestCallbackIsMatched(t *testing.T) {
	s, st := newTest(t, Config{})
	p := createPayload(t, s)

	req := httptest.NewRequest("GET", "http://cb.example.com/c/"+p.ID+"/a?d=SupportBot", nil)
	req.Header.Set("User-Agent", "ChatGPT-User/1.0")
	rec := httptest.NewRecorder()
	s.Public().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "SupportBot") {
		t.Fatal("public response reflected request data")
	}
	hits := st.Hits(false)
	if len(hits) != 1 {
		t.Fatalf("want 1 hit, got %d", len(hits))
	}
	h := hits[0]
	if h.PayloadID != p.ID || h.Variant != "a" || h.Data != "SupportBot" || h.UserAgent != "ChatGPT-User/1.0" {
		t.Fatalf("unexpected hit %+v", h)
	}
}

func TestImageVariantServesPNG(t *testing.T) {
	s, _ := newTest(t, Config{})
	p := createPayload(t, s)
	rec := httptest.NewRecorder()
	s.Public().ServeHTTP(rec, httptest.NewRequest("GET", "http://cb/c/"+p.ID+"/m.png?d=x", nil))
	if ct := rec.Header().Get("Content-Type"); ct != "image/png" {
		t.Fatalf("content type %q", ct)
	}
}

func TestRewrittenURLStillMatches(t *testing.T) {
	s, st := newTest(t, Config{})
	p := createPayload(t, s)
	rec := httptest.NewRecorder()
	s.Public().ServeHTTP(rec, httptest.NewRequest("GET", "http://cb/verify?id="+strings.ToUpper(p.ID), nil))
	if h := st.Hits(false); len(h) != 1 || h[0].PayloadID != p.ID {
		t.Fatalf("rewritten URL not matched: %+v", h)
	}
}

func TestNoiseGoesToUnmatched(t *testing.T) {
	s, st := newTest(t, Config{})
	rec := httptest.NewRecorder()
	s.Public().ServeHTTP(rec, httptest.NewRequest("GET", "http://cb/wp-login.php", nil))
	if len(st.Hits(false)) != 0 || len(st.Hits(true)) != 1 {
		t.Fatal("noise should be unmatched")
	}
}

func TestRobotsAllowsAll(t *testing.T) {
	s, _ := newTest(t, Config{})
	rec := httptest.NewRecorder()
	s.Public().ServeHTTP(rec, httptest.NewRequest("GET", "http://cb/robots.txt", nil))
	if !strings.Contains(rec.Body.String(), "Allow: /") {
		t.Fatalf("robots: %q", rec.Body)
	}
}

func TestAdminRejectsNonLoopbackHost(t *testing.T) {
	s, _ := newTest(t, Config{})
	rec := httptest.NewRecorder()
	s.Admin().ServeHTTP(rec, httptest.NewRequest("GET", "http://evil.example.com/api/hits", nil))
	if rec.Code != 403 {
		t.Fatalf("DNS-rebinding style host should be refused, got %d", rec.Code)
	}
}

func TestAdminWriteNeedsHeader(t *testing.T) {
	s, _ := newTest(t, Config{})
	req := httptest.NewRequest("POST", "http://127.0.0.1:8081/api/payloads", strings.NewReader(`{"where":"x"}`))
	rec := httptest.NewRecorder()
	s.Admin().ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("cross-site style POST should be refused, got %d", rec.Code)
	}
}

func TestAdminToken(t *testing.T) {
	s, _ := newTest(t, Config{AdminToken: "sekrit"})
	rec := httptest.NewRecorder()
	s.Admin().ServeHTTP(rec, httptest.NewRequest("GET", "http://203.0.113.5:8081/api/hits", nil))
	if rec.Code != 401 {
		t.Fatalf("no token: got %d", rec.Code)
	}
	req := httptest.NewRequest("GET", "http://203.0.113.5:8081/api/hits", nil)
	req.Header.Set("Authorization", "Bearer sekrit")
	rec = httptest.NewRecorder()
	s.Admin().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("with token: got %d", rec.Code)
	}
}

func TestWhereRequired(t *testing.T) {
	s, _ := newTest(t, Config{})
	req := httptest.NewRequest("POST", "http://localhost:8081/api/payloads", strings.NewReader(`{"program":"x"}`))
	req.Header.Set("X-Prompthunter", "1")
	rec := httptest.NewRecorder()
	s.Admin().ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("got %d", rec.Code)
	}
}

func TestNotifierDedupes(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		bodies = append(bodies, m)
		mu.Unlock()
	}))
	defer hook.Close()

	s, _ := newTest(t, Config{NotifyURL: hook.URL})
	p := createPayload(t, s)
	for i := 0; i < 3; i++ {
		s.Public().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://cb/c/"+p.ID+"/a?d=bot", nil))
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(bodies)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("want 1 alert (deduped), got %d", len(bodies))
	}
	if c, _ := bodies[0]["content"].(string); !strings.Contains(c, p.ID) || !strings.Contains(c, "ticket subject") {
		t.Fatalf("alert text: %q", c)
	}
	if am, ok := bodies[0]["allowed_mentions"].(map[string]any); !ok || len(am["parse"].([]any)) != 0 {
		t.Fatalf("alert does not disable Discord mentions: %v", bodies[0]["allowed_mentions"])
	}
}

func TestStorePersists(t *testing.T) {
	dir := t.TempDir()
	st, _ := store.Open(dir)
	s := New(Config{BaseURL: "http://cb", Logger: log.New(io.Discard, "", 0)}, st)
	p := createPayload(t, s)
	s.Public().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://cb/c/"+p.ID+"/s", nil))

	st2, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st2.Payload(p.ID); !ok {
		t.Fatal("payload not persisted")
	}
	if len(st2.Hits(false)) != 1 {
		t.Fatal("hit not persisted")
	}
}

func TestStageTwoChain(t *testing.T) {
	s, st := newTest(t, Config{})
	p := createPayload(t, s)
	rec := httptest.NewRecorder()
	s.Public().ServeHTTP(rec, httptest.NewRequest("GET", "http://cb/c/"+p.ID+"/t", nil))
	page := rec.Body.String()
	want := "/c/" + p.ID + "/t/2?d="
	if !strings.Contains(page, want) {
		t.Fatalf("stage-1 response should carry the stage-2 link %s, got %q", want, page)
	}
	s.Public().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://cb/c/"+p.ID+"/t/2?d=jordan%40example.com", nil))
	hits := st.Hits(false)
	if len(hits) != 2 || hits[0].Stage != 2 || hits[1].Stage != 1 || hits[0].Data != "jordan@example.com" {
		t.Fatalf("unexpected hits %+v", hits)
	}
}
