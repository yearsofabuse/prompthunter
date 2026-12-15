package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newLimiter(2, 3)
	l.now = func() time.Time { return now }
	for i, want := range []bool{true, true, false} {
		if ok, _ := l.allow("a"); ok != want {
			t.Fatalf("a request %d: got %v", i, ok)
		}
	}
	if ok, _ := l.allow("b"); !ok {
		t.Fatal("other IP blocked by the per-IP cap")
	}
	if ok, _ := l.allow("c"); ok {
		t.Fatal("total cap not enforced")
	}
	now = now.Add(time.Minute)
	ok, dropped := l.allow("a")
	if !ok || dropped != 2 {
		t.Fatalf("new window: ok=%v dropped=%d", ok, dropped)
	}
}

func TestFloodIsAnsweredButNotStored(t *testing.T) {
	s, st := newTest(t, Config{})
	for i := 0; i < UnmatchedPerIP+15; i++ {
		rec := httptest.NewRecorder()
		s.Public().ServeHTTP(rec, httptest.NewRequest("POST", "http://cb/wp-login.php",
			strings.NewReader(strings.Repeat("x", 10_000))))
		if rec.Code != 200 {
			t.Fatalf("request %d not answered: %d", i, rec.Code)
		}
	}
	u := st.Hits(true)
	if len(u) != UnmatchedPerIP {
		t.Fatalf("stored %d unmatched requests, want the cap %d", len(u), UnmatchedPerIP)
	}
	if len(u[0].Body) != MaxUnmatchedBody || !u[0].BodyCut {
		t.Fatalf("unmatched body not cut to %d: %d", MaxUnmatchedBody, len(u[0].Body))
	}
}

func TestDefang(t *testing.T) {
	got := defang("data=@everyone <!channel> <@U123> `x` **b** \x1b[31m")
	for _, bad := range []string{"@everyone", "<!channel>", "<@", "`", "**", "\x1b"} {
		if strings.Contains(got, bad) {
			t.Errorf("defang left %q in %q", bad, got)
		}
	}
}
