package main

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// progress renders a live area on stderr: the most recent results followed
// by a progress bar. Everything is erased when the scan finishes so only
// the final table remains on screen.
type progress struct {
	st       *style
	total    int
	infinite bool
	done     atomic.Int64
	found    atomic.Int64
	start    time.Time
	live     func(max int) []string
	mu       sync.Mutex
	lines    int
	stop     chan struct{}
	stopped  chan struct{}
}

func newProgress(st *style, total int, infinite bool, live func(int) []string) *progress {
	return &progress{st: st, total: total, infinite: infinite, live: live, start: time.Now(),
		stop: make(chan struct{}), stopped: make(chan struct{})}
}

func (p *progress) run() {
	if !p.st.progress {
		close(p.stopped)
		return
	}
	go func() {
		defer close(p.stopped)
		t := time.NewTicker(150 * time.Millisecond)
		defer t.Stop()
		for {
			p.draw()
			select {
			case <-p.stop:
				p.clear()
				return
			case <-t.C:
			}
		}
	}()
}

func (p *progress) finish() {
	select {
	case <-p.stop:
	default:
		close(p.stop)
	}
	<-p.stopped
}

func (p *progress) clear() {
	var b strings.Builder
	b.WriteString("\r")
	if p.lines > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", p.lines)
	}
	b.WriteString("\x1b[J")
	os.Stderr.WriteString(b.String())
	p.lines = 0
}

func (p *progress) draw() {
	maxLive := min(12, max(p.st.termHeight-4, 0))
	var b strings.Builder
	b.WriteString("\r")
	if p.lines > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", p.lines)
	}
	b.WriteString("\x1b[J")
	lines := 0
	if p.live != nil && maxLive > 0 {
		for _, l := range p.live(maxLive) {
			b.WriteString(fitLine(l, p.st.width-1))
			b.WriteString("\n")
			lines++
		}
	}
	done, total := int(p.done.Load()), p.total
	elapsed := time.Since(p.start).Truncate(100 * time.Millisecond)
	var status string
	if p.infinite {
		status = fmt.Sprintf(" %s  hosts up: %d  elapsed %s  %s", spinner(elapsed), p.found.Load(), elapsed,
			p.st.e(cDim, "(Ctrl+C to stop)"))
	} else {
		pct := 0.0
		if total > 0 {
			pct = float64(done) / float64(total)
		}
		barW := min(30, max(p.st.width-60, 10))
		fill := int(pct * float64(barW))
		bar := p.st.e(cGreen, strings.Repeat("█", fill)) + p.st.e(cGray, strings.Repeat("░", barW-fill))
		status = fmt.Sprintf(" %s %3.0f%%  %d/%d hosts  up: %s  %s", bar, pct*100, done, total,
			p.st.e(cGreen, fmt.Sprint(p.found.Load())), elapsed)
	}
	b.WriteString(status)
	p.lines = lines
	os.Stderr.WriteString(b.String())
}

func spinner(d time.Duration) string {
	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	return frames[int(d/(150*time.Millisecond))%len(frames)]
}

// fitLine truncates a line (that may contain ANSI codes) to w visible runes.
func fitLine(s string, w int) string {
	if visibleLen(s) <= w {
		return s
	}
	var b strings.Builder
	n := 0
	inEsc := false
	for _, r := range s {
		if r == 0x1b {
			inEsc = true
		}
		if inEsc {
			b.WriteRune(r)
			if r == 'm' {
				inEsc = false
			}
			continue
		}
		if n >= w-1 {
			continue
		}
		b.WriteRune(r)
		n++
	}
	b.WriteString("…")
	if strings.ContainsRune(s, 0x1b) {
		b.WriteString(cReset)
	}
	return b.String()
}

func visibleLen(s string) int {
	n := 0
	inEsc := false
	for _, r := range s {
		switch {
		case r == 0x1b:
			inEsc = true
		case inEsc:
			if r == 'm' {
				inEsc = false
			}
		default:
			n++
		}
	}
	return n
}
