// Command alleria is a fast and light network scanner.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"time"
)

// version is overridden at build time: -ldflags "-X main.version=1.0.0"
var version = "dev"

func main() {
	cfg, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "alleria: "+err.Error())
		os.Exit(2)
	}
	if cfg.Help {
		fmt.Printf(usage, version)
		return
	}
	if cfg.Version {
		fmt.Printf("alleria %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return
	}
	runtime.GOMAXPROCS(min(cfg.Threads, runtime.NumCPU()))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	st := newStyle(cfg)

	var run func(context.Context, *Config, *style) error
	switch {
	case cfg.Calc:
		run = func(_ context.Context, c *Config, s *style) error { return runCalc(c, s) }
	case cfg.Listen:
		run = runListen
	case cfg.Test:
		run = runTest
	case cfg.Trace:
		run = runTrace
	case cfg.SSL != "":
		run = runSSL
	case cfg.Stats != "":
		run = runStats
	case cfg.Iface:
		run = runInterfaces
	case cfg.VT:
		run = runVT
	default:
		run = runScan
	}
	if cfg.Loop > 0 {
		err = loop(ctx, cfg, st, run)
	} else {
		err = run(ctx, cfg, st)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, st.e(cRed, "alleria: "+err.Error()))
		os.Exit(1)
	}
}

// loop repeats run every cfg.Loop (measured from the start of each run)
// until Ctrl+C. Previous output is kept; human-readable runs are separated
// by a timestamped header.
func loop(ctx context.Context, cfg *Config, st *style, run func(context.Context, *Config, *style) error) error {
	for i := 1; ctx.Err() == nil; i++ {
		start := time.Now()
		if !cfg.JSON && !cfg.CSV {
			hdr := fmt.Sprintf("── run %d · %s · every %s ", i, start.Format("2006-01-02 15:04:05"), cfg.Loop)
			fmt.Println(st.c(cBold+cBlue, hdr+repeatRune('─', max(st.width-visibleLen(hdr)-1, 3))))
		}
		if err := run(ctx, cfg, st); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			fmt.Fprintln(os.Stderr, st.e(cRed, "alleria: "+err.Error()))
		}
		if !cfg.JSON && !cfg.CSV {
			fmt.Println()
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Until(start.Add(cfg.Loop))):
		}
	}
	return nil
}

func repeatRune(r rune, n int) string {
	b := make([]rune, n)
	for i := range b {
		b[i] = r
	}
	return string(b)
}
