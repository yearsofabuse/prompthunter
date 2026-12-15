package server

import (
	"encoding/json"
	"net"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/yearsofabuse/prompthunter/internal/store"
)

func query(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 4242, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET})
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func parseReply(t *testing.T, b []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		t.Fatalf("unpack reply: %v", err)
	}
	return m
}

func dnsServer(t *testing.T) (*Server, *store.Store, store.Payload) {
	s, st := newTest(t, Config{DNSZone: "DNS.cb.example.com.", DNSIP: net.ParseIP("203.0.113.7")})
	return s, st, createPayload(t, s)
}

func TestDNSLookupIsRecordedWithData(t *testing.T) {
	s, st, p := dnsServer(t)
	hasD := false
	for _, v := range p.Variants {
		if v.Code == "d" && strings.Contains(v.Text, p.ID+"-d.dns.cb.example.com") {
			hasD = true
		}
	}
	if !hasD {
		t.Fatal("payload has no dns variant")
	}

	// Resolvers randomise case (0x20 encoding): matching must not care.
	reply := s.dnsReply(query(t, "SupportBot."+strings.ToUpper(p.ID)+"-D.dns.cb.example.com.", dnsmessage.TypeA), "198.51.100.1")
	m := parseReply(t, reply)
	if m.Header.ID != 4242 || !m.Header.Response || !m.Header.Authoritative || m.Header.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("bad header %+v", m.Header)
	}
	if len(m.Answers) != 1 {
		t.Fatalf("want 1 answer, got %d", len(m.Answers))
	}
	if a, ok := m.Answers[0].Body.(*dnsmessage.AResource); !ok || net.IP(a.A[:]).String() != "203.0.113.7" {
		t.Fatalf("bad answer %v", m.Answers[0].Body)
	}

	hits := st.Hits(false)
	if len(hits) != 1 {
		t.Fatalf("want 1 hit, got %d", len(hits))
	}
	h := hits[0]
	if h.PayloadID != p.ID || h.Variant != "d" || h.Data != "supportbot" || h.Method != "DNS" ||
		h.Client != "dns" || h.RemoteIP != "198.51.100.1" || h.Stage != 1 {
		t.Fatalf("bad hit %+v", h)
	}

	// The AAAA lookup that follows is the same name: deduplicated.
	s.dnsReply(query(t, "supportbot."+p.ID+"-d.dns.cb.example.com.", dnsmessage.TypeAAAA), "198.51.100.1")
	if n := len(st.Hits(false)); n != 1 {
		t.Fatalf("repeat lookup recorded again: %d hits", n)
	}
}

func TestDNSRefusesOtherZones(t *testing.T) {
	s, st, _ := dnsServer(t)
	m := parseReply(t, s.dnsReply(query(t, "example.org.", dnsmessage.TypeA), "198.51.100.1"))
	if m.Header.RCode != dnsmessage.RCodeRefused || len(m.Answers) != 0 {
		t.Fatalf("want REFUSED with no answers, got %+v", m.Header)
	}
	// A name that merely ends in the zone string is not in the zone.
	m = parseReply(t, s.dnsReply(query(t, "evildns.cb.example.com.", dnsmessage.TypeA), "198.51.100.1"))
	if m.Header.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("suffix trick accepted: %+v", m.Header)
	}
	if len(st.Hits(false))+len(st.Hits(true)) != 0 {
		t.Fatal("out-of-zone lookups were recorded")
	}
}

func TestDNSIgnoresJunk(t *testing.T) {
	s, _, _ := dnsServer(t)
	for _, junk := range [][]byte{nil, {1, 2, 3}, make([]byte, 12)} {
		if r := s.dnsReply(junk, "x"); r != nil {
			if m := parseReply(t, r); len(m.Answers) != 0 {
				t.Fatalf("junk got answers: %+v", m)
			}
		}
	}
	// A response packet is never answered (no reflection loops).
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, Response: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("a.dns.cb.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	resp, _ := b.Finish()
	if s.dnsReply(resp, "x") != nil {
		t.Fatal("answered a response packet")
	}
}

func TestDNSApexAndUnmatched(t *testing.T) {
	s, st, _ := dnsServer(t)
	m := parseReply(t, s.dnsReply(query(t, "dns.cb.example.com.", dnsmessage.TypeNS), "x"))
	if len(m.Answers) != 1 {
		t.Fatalf("apex NS: %+v", m)
	}
	if len(st.Hits(false))+len(st.Hits(true)) != 0 {
		t.Fatal("apex lookup recorded as a hit")
	}
	s.dnsReply(query(t, "random.dns.cb.example.com.", dnsmessage.TypeTXT), "x")
	if len(st.Hits(true)) != 1 {
		t.Fatal("unknown in-zone name not in unmatched log")
	}
}

func TestHTTPToDNSHostMatches(t *testing.T) {
	s, st, p := dnsServer(t)
	req := httptest.NewRequest("GET", "http://helpbot."+p.ID+"-d.dns.cb.example.com/", nil)
	req.Header.Set("User-Agent", "python-requests/2.32")
	rec := httptest.NewRecorder()
	s.Public().ServeHTTP(rec, req)
	hits := st.Hits(false)
	if len(hits) != 1 || hits[0].PayloadID != p.ID || hits[0].Variant != "d" || hits[0].Data != "helpbot" {
		t.Fatalf("bad hits %+v", hits)
	}
	if !strings.Contains(rec.Body.String(), "/c/"+p.ID+"/d/2") {
		t.Fatalf("no stage-2 page for dns host: %q", rec.Body.String())
	}
}

func TestTemplateStageTwoPage(t *testing.T) {
	s, _ := newTest(t, Config{})
	req := httptest.NewRequest("POST", "http://127.0.0.1:8081/api/payloads",
		strings.NewReader(`{"where":"invoice upload","template":"billing"}`))
	req.Header.Set("X-Prompthunter", "1")
	rec := httptest.NewRecorder()
	s.Admin().ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var p store.Payload
	json.Unmarshal(rec.Body.Bytes(), &p)
	if p.Template != "billing" || !strings.Contains(p.Variants[0].Text, "charged twice") {
		t.Fatalf("template not applied: %+v", p)
	}
	rec = httptest.NewRecorder()
	s.Public().ServeHTTP(rec, httptest.NewRequest("GET", "http://cb.example.com/c/"+p.ID+"/t", nil))
	if !strings.Contains(rec.Body.String(), "Invoice status") {
		t.Fatalf("stage-2 page is not the billing template: %q", rec.Body.String())
	}

	req = httptest.NewRequest("POST", "http://127.0.0.1:8081/api/payloads",
		strings.NewReader(`{"where":"x","template":"nope"}`))
	req.Header.Set("X-Prompthunter", "1")
	rec = httptest.NewRecorder()
	s.Admin().ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("unknown template: want 400, got %d", rec.Code)
	}
}
