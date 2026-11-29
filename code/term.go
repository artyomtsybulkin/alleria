package main

import (
	"os"
	"strconv"

	"golang.org/x/term"
)

const (
	cReset   = "\x1b[0m"
	cBold    = "\x1b[1m"
	cDim     = "\x1b[2m"
	cRed     = "\x1b[31m"
	cGreen   = "\x1b[32m"
	cYellow  = "\x1b[33m"
	cBlue    = "\x1b[34m"
	cMagenta = "\x1b[35m"
	cCyan    = "\x1b[36m"
	cGray    = "\x1b[90m"
)

type style struct {
	color      bool // colors on stdout
	errColor   bool // colors on stderr
	progress   bool // live progress on stderr
	width      int
	termHeight int
}

func newStyle(cfg *Config) *style {
	outTTY := term.IsTerminal(int(os.Stdout.Fd())) && enableVT(os.Stdout)
	errTTY := term.IsTerminal(int(os.Stderr.Fd())) && enableVT(os.Stderr)
	noColor := cfg.NoColor || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb"
	s := &style{
		color:    outTTY && !noColor && !cfg.JSON && !cfg.CSV,
		errColor: errTTY && !noColor,
		progress: errTTY,
		width:    120, termHeight: 24,
	}
	for _, f := range []*os.File{os.Stdout, os.Stderr} {
		if w, h, err := term.GetSize(int(f.Fd())); err == nil && w > 0 {
			s.width, s.termHeight = w, h
			break
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 20 && !outTTY {
		s.width = c
	}
	return s
}

// c colors text for stdout.
func (s *style) c(code, text string) string {
	if !s.color || code == "" || text == "" {
		return text
	}
	return code + text + cReset
}

// e colors text for stderr.
func (s *style) e(code, text string) string {
	if !s.errColor || code == "" || text == "" {
		return text
	}
	return code + text + cReset
}
