// Package store keeps payloads and hits in memory and appends every change
// to JSON Lines files, so the data survives restarts and is easy to grep.
package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/yearsofabuse/prompthunter/internal/payload"
)

// Payload is one planted payload: where it was put and what it asks for.
type Payload struct {
	ID       string            `json:"id"`
	Created  time.Time         `json:"created"`
	Program  string            `json:"program,omitempty"`
	Where    string            `json:"where"`
	Note     string            `json:"note,omitempty"`
	Ask      string            `json:"ask"`
	Template string            `json:"template,omitempty"` // stage-2 template; empty = support
	Variants []payload.Variant `json:"variants"`
}

// Hit is one request that reached the public listener.
type Hit struct {
	ID        string              `json:"id"`
	Time      time.Time           `json:"time"`
	PayloadID string              `json:"payload_id,omitempty"`
	Variant   string              `json:"variant,omitempty"`
	Stage     int                 `json:"stage,omitempty"` // 2 = the agent followed the page served by stage 1
	RemoteIP  string              `json:"remote_ip"`
	Method    string              `json:"method"`
	Host      string              `json:"host"`
	Path      string              `json:"path"`
	Query     string              `json:"query,omitempty"`
	Data      string              `json:"data,omitempty"` // decoded d= parameter
	UserAgent string              `json:"user_agent,omitempty"`
	Client    string              `json:"client,omitempty"` // classify.Kind
	Vendor    string              `json:"vendor,omitempty"`
	Headers   map[string][]string `json:"headers"`
	Body      string              `json:"body,omitempty"`
	BodyCut   bool                `json:"body_truncated,omitempty"`
}

// MaxUnmatched is how many unmatched hits (scanners, noise) stay in memory.
const MaxUnmatched = 500

// Store is safe for concurrent use.
type Store struct {
	mu        sync.RWMutex
	dir       string
	payloads  map[string]*Payload
	hits      []Hit
	unmatched []Hit
}

const (
	payloadsFile  = "payloads.jsonl"
	hitsFile      = "hits.jsonl"
	unmatchedFile = "unmatched.jsonl"
)

// Open loads (or creates) a store in dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, payloads: map[string]*Payload{}}
	if err := readLines(filepath.Join(dir, payloadsFile), func(b []byte) error {
		var p Payload
		if err := json.Unmarshal(b, &p); err != nil {
			return err
		}
		s.payloads[p.ID] = &p
		return nil
	}); err != nil {
		return nil, err
	}
	if err := readLines(filepath.Join(dir, hitsFile), func(b []byte) error {
		var h Hit
		if err := json.Unmarshal(b, &h); err != nil {
			return err
		}
		s.hits = append(s.hits, h)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := readLines(filepath.Join(dir, unmatchedFile), func(b []byte) error {
		var h Hit
		if err := json.Unmarshal(b, &h); err != nil {
			return err
		}
		s.unmatched = append(s.unmatched, h)
		if len(s.unmatched) > MaxUnmatched {
			s.unmatched = s.unmatched[1:]
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return s, nil
}

func readLines(path string, fn func([]byte) error) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		if err := fn(sc.Bytes()); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *Store) appendLine(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(s.dir, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// AddPayload saves a new payload.
func (s *Store) AddPayload(p Payload) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.payloads[p.ID]; ok {
		return errors.New("payload id already exists")
	}
	if err := s.appendLine(payloadsFile, p); err != nil {
		return err
	}
	s.payloads[p.ID] = &p
	return nil
}

// Payload returns one payload.
func (s *Store) Payload(id string) (Payload, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.payloads[id]
	if !ok {
		return Payload{}, false
	}
	return *p, true
}

// Payloads returns all payloads, newest first.
func (s *Store) Payloads() []Payload {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Payload, 0, len(s.payloads))
	for _, p := range s.payloads {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// AddHit saves a hit. Hits without a payload go to the unmatched log.
func (s *Store) AddHit(h Hit) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h.PayloadID == "" {
		if err := s.appendLine(unmatchedFile, h); err != nil {
			return err
		}
		s.unmatched = append(s.unmatched, h)
		if len(s.unmatched) > MaxUnmatched {
			s.unmatched = s.unmatched[1:]
		}
		return nil
	}
	if err := s.appendLine(hitsFile, h); err != nil {
		return err
	}
	s.hits = append(s.hits, h)
	return nil
}

// Hits returns matched hits (or unmatched ones), newest first.
func (s *Store) Hits(unmatched bool) []Hit {
	s.mu.RLock()
	defer s.mu.RUnlock()
	src := s.hits
	if unmatched {
		src = s.unmatched
	}
	out := make([]Hit, len(src))
	for i := range src {
		out[len(src)-1-i] = src[i]
	}
	return out
}

// HitCounts returns the number of matched hits per payload ID.
func (s *Store) HitCounts() map[string]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := map[string]int{}
	for _, h := range s.hits {
		m[h.PayloadID]++
	}
	return m
}
