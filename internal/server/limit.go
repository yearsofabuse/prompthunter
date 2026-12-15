package server

import (
	"sync"
	"time"
)

// limiter caps how many requests are recorded per minute, per source and in
// total. The public listener is on the internet and its URLs end up in
// places anyone can read, so without a cap a flood could fill the disk.
// Requests over the limit are still answered; they are just not stored.
type limiter struct {
	mu       sync.Mutex
	window   time.Time
	perIP    map[string]int
	total    int
	perIPMax int
	totalMax int
	dropped  int
	now      func() time.Time
}

func newLimiter(perIPMax, totalMax int) *limiter {
	return &limiter{perIP: map[string]int{}, perIPMax: perIPMax, totalMax: totalMax, now: time.Now}
}

// allow reports whether a request from ip may be recorded, and returns the
// number dropped in the previous window when a new window starts (for a log
// line), else 0.
func (l *limiter) allow(ip string) (ok bool, droppedBefore int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.window) >= time.Minute {
		droppedBefore = l.dropped
		l.window, l.total, l.dropped = now, 0, 0
		l.perIP = map[string]int{}
	}
	if l.total >= l.totalMax || l.perIP[ip] >= l.perIPMax {
		l.dropped++
		return false, droppedBefore
	}
	l.total++
	l.perIP[ip]++
	return true, droppedBefore
}
