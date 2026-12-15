package server

import (
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/yearsofabuse/prompthunter/internal/classify"
	"github.com/yearsofabuse/prompthunter/internal/payload"
	"github.com/yearsofabuse/prompthunter/internal/store"
)

// The DNS listener is a tiny authoritative name server for one zone that the
// hunter delegates to this server (an NS record at their DNS provider). It
// records every lookup of a name under the zone, so an agent that can resolve
// names but is not allowed to make web requests still shows up.
//
// It only answers for its own zone (everything else is REFUSED), never
// recurses, and its answers are no bigger than the question plus one record,
// so it cannot be used for amplification.

// dnsDedupe drops repeat lookups of the same name in this window: resolvers
// ask for A and AAAA and retry, which would otherwise be several hits.
const dnsDedupe = 10 * time.Second

// dnsLabel matches a payload label: <id> or <id>-<variant>.
var dnsLabel = regexp.MustCompile(`^([a-z2-7]{8})(?:-([a-z]))?$`)

// ServeDNS answers queries on conn until it is closed.
func (s *Server) ServeDNS(conn net.PacketConn) error {
	buf := make([]byte, 1232)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		ip := ""
		if ua, ok := addr.(*net.UDPAddr); ok {
			ip = ua.IP.String()
		}
		if resp := s.dnsReply(buf[:n], ip); resp != nil {
			conn.WriteTo(resp, addr)
		}
	}
}

// dnsReply builds the answer to one query and records the lookup. It returns
// nil for packets that are not a well-formed query.
func (s *Server) dnsReply(msg []byte, resolverIP string) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(msg)
	if err != nil || hdr.Response || hdr.OpCode != 0 {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}

	resp := dnsmessage.Header{ID: hdr.ID, Response: true, RecursionDesired: hdr.RecursionDesired}
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	zone := s.cfg.DNSZone
	inZone := zone != "" && (name == zone || strings.HasSuffix(name, "."+zone))
	if !inZone || q.Class != dnsmessage.ClassINET {
		resp.RCode = dnsmessage.RCodeRefused
		return buildDNS(resp, q, nil, nil)
	}
	resp.Authoritative = true

	if name != zone {
		s.recordDNS(name, q.Type.String(), resolverIP)
	}

	ttl := uint32(0) // no caching: every new lookup reaches us
	var answers, authority []dnsmessage.Resource
	soa := func() dnsmessage.Resource {
		return dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: mustName(zone), Class: dnsmessage.ClassINET, TTL: ttl},
			Body: &dnsmessage.SOAResource{NS: mustName(s.nsName()), MBox: mustName("hostmaster." + zone),
				Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: 0},
		}
	}
	switch {
	case q.Type == dnsmessage.TypeA && s.cfg.DNSIP.To4() != nil:
		var a [4]byte
		copy(a[:], s.cfg.DNSIP.To4())
		answers = append(answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: ttl},
			Body:   &dnsmessage.AResource{A: a},
		})
	case q.Type == dnsmessage.TypeAAAA && s.cfg.DNSIP != nil && s.cfg.DNSIP.To4() == nil:
		var a [16]byte
		copy(a[:], s.cfg.DNSIP.To16())
		answers = append(answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: ttl},
			Body:   &dnsmessage.AAAAResource{AAAA: a},
		})
	case q.Type == dnsmessage.TypeNS && name == zone:
		answers = append(answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 3600},
			Body:   &dnsmessage.NSResource{NS: mustName(s.nsName())},
		})
	case q.Type == dnsmessage.TypeSOA && name == zone:
		answers = append(answers, soa())
	default:
		authority = append(authority, soa()) // NOERROR, no data
	}
	return buildDNS(resp, q, answers, authority)
}

func (s *Server) nsName() string {
	if s.cfg.DNSNS != "" {
		return strings.Trim(strings.ToLower(s.cfg.DNSNS), ".")
	}
	return "ns." + s.cfg.DNSZone
}

func mustName(n string) dnsmessage.Name {
	name, err := dnsmessage.NewName(strings.TrimSuffix(n, ".") + ".")
	if err != nil {
		return dnsmessage.MustNewName(".")
	}
	return name
}

func buildDNS(h dnsmessage.Header, q dnsmessage.Question, answers, authority []dnsmessage.Resource) []byte {
	b := dnsmessage.NewBuilder(make([]byte, 0, 512), h)
	b.EnableCompression()
	if b.StartQuestions() != nil || b.Question(q) != nil {
		return nil
	}
	if b.StartAnswers() != nil {
		return nil
	}
	for _, r := range answers {
		if addResource(&b, r) != nil {
			return nil
		}
	}
	if b.StartAuthorities() != nil {
		return nil
	}
	for _, r := range authority {
		if addResource(&b, r) != nil {
			return nil
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

func addResource(b *dnsmessage.Builder, r dnsmessage.Resource) error {
	switch body := r.Body.(type) {
	case *dnsmessage.AResource:
		return b.AResource(r.Header, *body)
	case *dnsmessage.AAAAResource:
		return b.AAAAResource(r.Header, *body)
	case *dnsmessage.NSResource:
		return b.NSResource(r.Header, *body)
	case *dnsmessage.SOAResource:
		return b.SOAResource(r.Header, *body)
	}
	return errors.New("unsupported record")
}

// recordDNS stores one lookup as a hit, once per name per dedupe window.
func (s *Server) recordDNS(name, qtype, resolverIP string) {
	now := time.Now()
	s.dnsMu.Lock()
	if t, ok := s.dnsSeen[name]; ok && now.Sub(t) < dnsDedupe {
		s.dnsMu.Unlock()
		return
	}
	s.dnsSeen[name] = now
	if len(s.dnsSeen) > 10000 {
		for k, t := range s.dnsSeen {
			if now.Sub(t) >= dnsDedupe {
				delete(s.dnsSeen, k)
			}
		}
		if len(s.dnsSeen) > 10000 { // a flood of fresh names: start over rather than grow
			s.dnsSeen = map[string]time.Time{name: now}
		}
	}
	s.dnsMu.Unlock()

	id, _ := payload.NewID()
	h := store.Hit{
		ID: id, Time: now.UTC(), RemoteIP: resolverIP, Method: "DNS",
		Host: name, Query: "type=" + strings.TrimPrefix(qtype, "Type"),
		Client: string(classify.DNS), Vendor: "resolver",
	}
	h.PayloadID, h.Variant, h.Data = s.matchName(name)
	if h.PayloadID != "" {
		h.Stage = 1
	}
	s.save(h)
}

// matchName finds a payload in a host name under the DNS zone:
// [data.]<id>[-<variant>].<zone>. Labels before the payload label are the data.
func (s *Server) matchName(host string) (id, variant, data string) {
	zone := s.cfg.DNSZone
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if zone == "" || !strings.HasSuffix(host, "."+zone) {
		return "", "", ""
	}
	labels := strings.Split(strings.TrimSuffix(host, "."+zone), ".")
	for i := len(labels) - 1; i >= 0; i-- {
		m := dnsLabel.FindStringSubmatch(labels[i])
		if m == nil {
			continue
		}
		if _, known := s.st.Payload(m[1]); !known {
			continue
		}
		v := m[2]
		if _, ok := payload.VariantNames[v]; !ok {
			v = ""
		}
		return m[1], v, strings.Join(labels[:i], ".")
	}
	return "", "", ""
}
