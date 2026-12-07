// TEMPLATE: <one-line purpose>.
//
// Copy this folder, change the module path in go.mod, and replace every TODO.
// The shape: flags -> validate -> context with timeout and Ctrl-C -> work ->
// structured output on stdout -> diagnostics on stderr -> exit code.
//
// Build a static binary for another platform:
//
//	GOOS=windows GOARCH=amd64 go build -o tool.exe .
//	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o tool-arm64 .
//
// Exit status: 0 success, 1 runtime failure, 2 usage error.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"time"
)

var version = "0.1.0" // override at build time: go build -ldflags "-X main.version=1.2.3"

// Record is one unit of output. TODO: replace fields.
type Record struct {
	Source   string `json:"source"`
	Lines    int    `json:"lines"`
	NonEmpty int    `json:"non_empty"`
}

// analyze is the pure core: it reads from any io.Reader, so tests can pass a strings.Reader.
func analyze(ctx context.Context, name string, r io.Reader) (Record, error) {
	rec := Record{Source: name}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024) // allow lines up to 1 MiB
	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return rec, err // cancelled or timed out
		}
		rec.Lines++
		if len(sc.Bytes()) > 0 {
			rec.NonEmpty++
		}
	}
	return rec, sc.Err()
}

func main() {
	timeout := flag.Duration("timeout", 30*time.Second, "overall time limit")
	verbose := flag.Bool("v", false, "verbose diagnostics on stderr")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: %s [flags] FILE...\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}

	level := slog.LevelWarn
	if *verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()

	enc := json.NewEncoder(os.Stdout) // JSON Lines: one object per line
	failures := 0
	for _, path := range flag.Args() {
		logger.Debug("reading", "path", path)
		f, err := os.Open(path)
		if err != nil {
			logger.Error("open failed", "path", path, "err", err)
			failures++
			continue
		}
		rec, err := analyze(ctx, path, f)
		f.Close()
		if err != nil {
			logger.Error("analyze failed", "path", path, "err", err)
			failures++
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				break
			}
			continue
		}
		if err := enc.Encode(rec); err != nil {
			logger.Error("write failed", "err", err)
			os.Exit(1)
		}
	}
	if failures > 0 {
		os.Exit(1)
	}
}
