// Command alleria is a fast and light network scanner.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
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

	switch {
	case cfg.Calc:
		err = runCalc(cfg, st)
	case cfg.Listen:
		err = runListen(ctx, cfg, st)
	case cfg.Test:
		err = runTest(ctx, cfg, st)
	case cfg.Trace:
		err = runTrace(ctx, cfg, st)
	default:
		err = runScan(ctx, cfg, st)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, st.e(cRed, "alleria: "+err.Error()))
		os.Exit(1)
	}
}
