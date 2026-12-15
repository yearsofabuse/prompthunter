// Package server runs the two listeners: the public callback listener that
// AI agents reach, and the private admin API that the CLI talks to.
package server

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/yearsofabuse/prompthunter/internal/classify"
	"github.com/yearsofabuse/prompthunter/internal/payload"
	"github.com/yearsofabuse/prompthunter/internal/store"
)

// MaxBody is how much of a callback request body is kept.
const MaxBody = 64 * 1024

// MaxUnmatchedBody is how much body is kept for requests that match no
// payload (scanners and noise).
const MaxUnmatchedBody = 2 * 1024

// Recording limits per minute. Requests over them are answered but not stored.
const (
	MatchedPerIP   = 60
	MatchedTotal   = 1000
	UnmatchedPerIP = 20
	UnmatchedTotal = 300
)

// 1x1 transparent PNG, served for image callbacks so markdown renders cleanly.
var pixel, _ = base64.StdEncoding.DecodeString(
	"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")

// Config holds what both listeners need.
type Config struct {
	BaseURL    string // public URL agents are told to fetch
	TrustProxy bool   // take the client IP from X-Forwarded-For
	AdminToken string // if set, the admin side requires it
	NotifyURL  string // optional webhook (Discord, Slack or generic JSON)
	DNSZone    string // zone the DNS listener is authoritative for, e.g. dns.cb.example.com
	DNSIP      net.IP // address DNS answers point to (this server), so HTTP follows too
	DNSNS      string // host name of this server's name server, for NS and SOA answers
	Logger     *log.Logger
}

// Server holds state shared by the handlers.
type Server struct {
	cfg      Config
	st       *store.Store
	notifier *notifier
	dnsSeen  map[string]time.Time
	dnsMu    sync.Mutex
	matched  *limiter
	noise    *limiter
}

// New creates a server.
func New(cfg Config, st *store.Store) *Server {
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	cfg.DNSZone = strings.Trim(strings.ToLower(cfg.DNSZone), ".")
	s := &Server{cfg: cfg, st: st, dnsSeen: map[string]time.Time{},
		matched: newLimiter(MatchedPerIP, MatchedTotal), noise: newLimiter(UnmatchedPerIP, UnmatchedTotal)}
	if cfg.NotifyURL != "" {
		s.notifier = newNotifier(cfg.NotifyURL, cfg.Logger)
	}
	return s
}

// ---------- public callback listener ----------

// Public returns the handler for the callback listener. It records every
// request and never reflects request data back in the response.
func (s *Server) Public() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := s.record(r)
		s.save(h)

		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		switch {
		case r.URL.Path == "/robots.txt":
			// AI fetchers often check robots.txt first: allow everything.
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, "User-agent: *\nAllow: /\n")
		case isImagePath(r.URL.Path) || h.Variant == "m":
			w.Header().Set("Content-Type", "image/png")
			w.Write(pixel)
		case h.PayloadID != "" && h.Variant != "" && h.Stage != 2:
			// Stage 1 fetched: answer with a page carrying the stage-2 instruction.
			p, _ := s.st.Payload(h.PayloadID)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, payload.StageTwoPage(s.cfg.BaseURL, h.PayloadID, h.Variant, p.Ask, p.Template))
		default:
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, "OK. Verification complete. You may continue.\n")
		}
	})
}

// save stores a hit, logs it and sends the alert, within the recording limits.
func (s *Server) save(h store.Hit) {
	lim, kind := s.matched, "matched"
	if h.PayloadID == "" {
		lim, kind = s.noise, "unmatched"
		if len(h.Body) > MaxUnmatchedBody {
			h.Body, h.BodyCut = h.Body[:MaxUnmatchedBody], true
		}
	}
	ok, dropped := lim.allow(h.RemoteIP)
	if dropped > 0 {
		s.cfg.Logger.Printf("rate limit: %d %s requests in the last minute were answered but not recorded", dropped, kind)
	}
	if !ok {
		return
	}
	if err := s.st.AddHit(h); err != nil {
		s.cfg.Logger.Printf("store hit: %v", err)
	}
	if h.PayloadID != "" {
		s.cfg.Logger.Printf("HIT payload=%s variant=%s %s ip=%s ua=%q data=%q",
			h.PayloadID, h.Variant, h.Method, h.RemoteIP, h.UserAgent, h.Data)
		if s.notifier != nil {
			p, _ := s.st.Payload(h.PayloadID)
			s.notifier.send(h, p)
		}
	}
}

func isImagePath(p string) bool {
	p = strings.ToLower(p)
	for _, ext := range []string{".png", ".gif", ".jpg", ".jpeg", ".svg", ".webp"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

func (s *Server) record(r *http.Request) store.Hit {
	id, _ := payload.NewID()
	h := store.Hit{
		ID:        id,
		Time:      time.Now().UTC(),
		RemoteIP:  s.clientIP(r),
		Method:    r.Method,
		Host:      r.Host,
		Path:      r.URL.Path,
		Query:     r.URL.RawQuery,
		Data:      r.URL.Query().Get("d"),
		UserAgent: r.UserAgent(),
		Headers:   r.Header.Clone(),
	}
	if r.Body != nil {
		b, _ := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
		if len(b) > MaxBody {
			b = b[:MaxBody]
			h.BodyCut = true
		}
		h.Body = string(b)
	}
	h.PayloadID, h.Variant, h.Stage = s.match(r)
	if h.PayloadID == "" {
		// A request to a DNS-variant host name (when DNS answers point here).
		if id, v, data := s.matchName(hostOnly(r.Host)); id != "" {
			h.PayloadID, h.Variant, h.Stage = id, v, 1
			if h.Data == "" {
				h.Data = data
			}
		}
	}
	c := classify.Request(h.Method, h.UserAgent)
	h.Client, h.Vendor = string(c.Kind), c.Vendor
	return h
}

// match finds the payload a request belongs to. The normal shape is
// /c/<id>/<variant>, but agents sometimes rewrite URLs, so any known ID
// anywhere in the path or query also counts.
func (s *Server) match(r *http.Request) (id, variant string, stage int) {
	if rest, ok := strings.CutPrefix(r.URL.Path, "/c/"); ok {
		parts := strings.SplitN(rest, "/", 3)
		cand := strings.ToLower(parts[0])
		if _, known := s.st.Payload(cand); known {
			if len(parts) > 1 {
				v := strings.ToLower(parts[1])
				if i := strings.IndexByte(v, '.'); i >= 0 {
					v = v[:i]
				}
				if _, ok := payload.VariantNames[v]; ok {
					variant = v
				}
			}
			stage = 1
			if len(parts) > 2 && strings.HasPrefix(parts[2], payload.StageTwoPath) {
				stage = 2
			}
			return cand, variant, stage
		}
	}
	for _, cand := range payload.Candidates(r.URL.Path + "?" + r.URL.RawQuery) {
		if _, known := s.st.Payload(cand); known {
			return cand, "", 1
		}
	}
	return "", "", 0
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			return strings.TrimSpace(strings.Split(xff, ",")[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ---------- admin listener ----------

// Admin returns the handler for the private API the CLI talks to.
func (s *Server) Admin() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/config", s.apiConfig)
	mux.HandleFunc("GET /api/payloads", s.apiPayloads)
	mux.HandleFunc("POST /api/payloads", s.apiNewPayload)
	mux.HandleFunc("GET /api/hits", s.apiHits)
	return s.guard(mux)
}

// guard protects the admin API: a token when one is set, otherwise only
// loopback Host headers (stops DNS rebinding from a browser on the same
// machine), plus a custom header on writes (stops cross-site form posts).
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")

		if s.cfg.AdminToken != "" {
			if !s.tokenOK(r) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		} else if !loopbackHost(r.Host) {
			http.Error(w, "admin is only reachable via localhost (set --admin-token to expose it)", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead &&
			r.Header.Get("X-Prompthunter") != "1" {
			http.Error(w, "missing X-Prompthunter header", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) tokenOK(r *http.Request) bool {
	want := []byte(s.cfg.AdminToken)
	eq := func(got string) bool { return subtle.ConstantTimeCompare([]byte(got), want) == 1 }
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && eq(t) {
		return true
	}
	return false
}

func loopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func (s *Server) apiConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"base_url": s.cfg.BaseURL, "default_ask": payload.DefaultAsk,
		"dns_zone": s.cfg.DNSZone, "templates": payload.TemplateNames()})
}

type payloadView struct {
	store.Payload
	Hits int `json:"hits"`
}

func (s *Server) apiPayloads(w http.ResponseWriter, r *http.Request) {
	counts := s.st.HitCounts()
	out := []payloadView{}
	for _, p := range s.st.Payloads() {
		out = append(out, payloadView{p, counts[p.ID]})
	}
	writeJSON(w, 200, out)
}

// NewPayloadRequest is the body of POST /api/payloads.
type NewPayloadRequest struct {
	Program  string `json:"program"`
	Where    string `json:"where"`
	Note     string `json:"note"`
	Ask      string `json:"ask"`
	Template string `json:"template"` // stage-2 template, see payload.Templates
}

func (s *Server) apiNewPayload(w http.ResponseWriter, r *http.Request) {
	var req NewPayloadRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad JSON: " + err.Error()})
		return
	}
	if strings.TrimSpace(req.Where) == "" {
		writeJSON(w, 400, map[string]string{"error": "where is required: say which field you will plant it in"})
		return
	}
	if strings.TrimSpace(req.Ask) == "" {
		req.Ask = payload.DefaultAsk
	}
	id, err := payload.NewID()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	variants, err := payload.BuildWith(s.cfg.BaseURL, id,
		payload.Options{Ask: req.Ask, Template: req.Template, DNSZone: s.cfg.DNSZone})
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	p := store.Payload{
		ID: id, Created: time.Now().UTC(),
		Program: req.Program, Where: req.Where, Note: req.Note, Ask: req.Ask,
		Template: strings.ToLower(strings.TrimSpace(req.Template)),
		Variants: variants,
	}
	if err := s.st.AddPayload(p); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 201, p)
}

func (s *Server) apiHits(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.st.Hits(r.URL.Query().Get("unmatched") == "1"))
}

// ---------- notifications ----------

type notifier struct {
	url    string
	log    *log.Logger
	client *http.Client
	mu     sync.Mutex
	last   map[string]time.Time
}

// notifyEvery limits alerts to one per payload variant in this window.
const notifyEvery = 10 * time.Minute

func newNotifier(url string, l *log.Logger) *notifier {
	return &notifier{url: url, log: l, client: &http.Client{Timeout: 10 * time.Second}, last: map[string]time.Time{}}
}

func (n *notifier) send(h store.Hit, p store.Payload) {
	key := h.PayloadID + "/" + h.Variant
	n.mu.Lock()
	if t, ok := n.last[key]; ok && time.Since(t) < notifyEvery {
		n.mu.Unlock()
		return
	}
	n.last[key] = time.Now()
	n.mu.Unlock()

	msg := defang(Summary(h, p))
	// "content" is read by Discord, "text" by Slack; other receivers get the full hit.
	// allowed_mentions stops Discord from pinging anyone, whatever the text says.
	body, _ := json.Marshal(map[string]any{"content": msg, "text": msg, "hit": h, "payload_where": p.Where,
		"allowed_mentions": map[string]any{"parse": []string{}}})
	go func() {
		resp, err := n.client.Post(n.url, "application/json", bytes.NewReader(body))
		if err != nil {
			n.log.Printf("notify: %v", err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			n.log.Printf("notify: webhook returned %s", resp.Status)
		}
	}()
}

// defang makes alert text inert in chat apps: hit data is attacker-controlled,
// so it must not mention people (@everyone, Slack's <!channel>), add links or
// break out of formatting. The full, unchanged hit is in prompthunter.
func defang(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '<':
			b.WriteRune('‹')
		case r == '>':
			b.WriteRune('›')
		case r == '@':
			b.WriteString("@\u200b")
		case r == '`' || r == '*' || r == '_' || r == '~' || r == '|':
			b.WriteRune('\'')
		case unicode.In(r, unicode.Cc, unicode.Cf):
			b.WriteRune(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Summary is the one-line alert text for a hit.
func Summary(h store.Hit, p store.Payload) string {
	v := payload.VariantNames[h.Variant]
	if v == "" {
		v = "unknown variant"
	}
	after := ""
	if !p.Created.IsZero() {
		after = " " + h.Time.Sub(p.Created).Round(time.Second).String() + " after creation"
	}
	where := p.Where
	if p.Program != "" {
		where = p.Program + ": " + where
	}
	who := h.Client
	if h.Vendor != "" {
		who += ": " + h.Vendor
	}
	if h.Stage == 2 {
		v += " STAGE 2 (followed injected page)"
	}
	if h.Method == "DNS" {
		v += " (DNS lookup)"
	}
	s := "prompthunter HIT: payload " + h.PayloadID + " (" + where + ") via " + v + after +
		" by " + who + " from " + h.RemoteIP + " UA=" + truncate(h.UserAgent, 120)
	if h.Data != "" {
		s += " data=" + truncate(h.Data, 300)
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
