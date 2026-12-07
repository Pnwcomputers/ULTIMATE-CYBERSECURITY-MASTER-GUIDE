// port_policy_check verifies that TCP services on hosts you manage match an
// expected policy: ports that should answer do, and ports that should be closed
// or filtered do not.
//
// It is a firewall/exposure regression test, not a scanner. Every target is an
// explicit host:port line in a policy file; there is no CIDR or range expansion,
// concurrency and rate are capped, and only a TCP connect is attempted (no
// banner reads, no payloads).
//
// Policy file (CSV, header required):
//
//	host,port,expect,note
//	10.0.20.5,22,open,bastion SSH
//	10.0.20.5,3389,closed,RDP must not be exposed
//
// Usage:
//
//	go run . -policy policy.csv
//	go run . -policy policy.csv -format json -timeout 1500ms -workers 16
//
// Exit status: 0 = every check matched, 1 = at least one mismatch,
// 2 = usage or policy error.
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	schemaVersion = 1
	maxTargets    = 2000 // a policy for hosts you manage, not the internet
	maxWorkers    = 64
)

// Check is one row of the policy.
type Check struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Expect string `json:"expect"` // "open" or "closed"
	Note   string `json:"note,omitempty"`
}

// Result is what we observed for one Check.
type Result struct {
	Check
	Observed  string `json:"observed"` // open | closed | filtered | error
	Match     bool   `json:"match"`
	LatencyMs int64  `json:"latency_ms"`
	Detail    string `json:"detail,omitempty"`
}

// loadPolicy parses and validates the CSV so bad input fails before any dial.
func loadPolicy(r io.Reader) ([]Check, error) {
	reader := csv.NewReader(r)
	reader.FieldsPerRecord = -1 // allow the optional note column to be absent
	header, err := reader.Read()
	if err != nil {
		return nil, fmt.Errorf("reading header: %w", err)
	}
	if len(header) < 3 || strings.TrimSpace(header[0]) != "host" ||
		strings.TrimSpace(header[1]) != "port" || strings.TrimSpace(header[2]) != "expect" {
		return nil, errors.New("header must start with host,port,expect")
	}
	var checks []Check
	seen := map[string]bool{}
	for line := 2; ; line++ {
		rec, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if len(rec) < 3 {
			return nil, fmt.Errorf("line %d: need host,port,expect", line)
		}
		host := strings.TrimSpace(rec[0])
		if host == "" || strings.ContainsAny(host, "/*, ") {
			return nil, fmt.Errorf("line %d: host must be a single name or address (no ranges)", line)
		}
		port, err := strconv.Atoi(strings.TrimSpace(rec[1]))
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("line %d: port must be 1-65535", line)
		}
		expect := strings.ToLower(strings.TrimSpace(rec[2]))
		if expect != "open" && expect != "closed" {
			return nil, fmt.Errorf("line %d: expect must be open or closed", line)
		}
		key := net.JoinHostPort(host, strconv.Itoa(port))
		if seen[key] {
			return nil, fmt.Errorf("line %d: duplicate target %s", line, key)
		}
		seen[key] = true
		note := ""
		if len(rec) > 3 {
			note = strings.TrimSpace(rec[3])
		}
		checks = append(checks, Check{Host: host, Port: port, Expect: expect, Note: note})
		if len(checks) > maxTargets {
			return nil, fmt.Errorf("more than %d targets; split the policy", maxTargets)
		}
	}
	if len(checks) == 0 {
		return nil, errors.New("policy has no checks")
	}
	return checks, nil
}

// probe performs one TCP connect and classifies the outcome.
//
// A refused connection (RST) means "closed": something answered and said no.
// A timeout usually means "filtered": a firewall dropped the packet silently.
// For an "expect closed" rule, both count as a match.
func probe(ctx context.Context, c Check, timeout time.Duration) Result {
	start := time.Now()
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)))
	r := Result{Check: c, LatencyMs: time.Since(start).Milliseconds()}
	switch {
	case err == nil:
		_ = conn.Close() // connect only: we never read or write application data
		r.Observed = "open"
	case isRefused(err):
		r.Observed = "closed"
	case isTimeout(err):
		r.Observed = "filtered"
	default:
		r.Observed = "error"
		r.Detail = err.Error() // DNS failure, no route, etc.
	}
	if c.Expect == "open" {
		r.Match = r.Observed == "open"
	} else {
		r.Match = r.Observed == "closed" || r.Observed == "filtered"
	}
	return r
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isRefused(err error) bool {
	// syscall.ECONNREFUSED is platform-specific; the message check keeps this portable.
	return strings.Contains(strings.ToLower(err.Error()), "refused")
}

// run fans checks out to a bounded worker pool and paces new connections.
func run(ctx context.Context, checks []Check, workers int, timeout, gap time.Duration) []Result {
	jobs := make(chan int)
	results := make([]Result, len(checks))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = probe(ctx, checks[i], timeout)
			}
		}()
	}
	ticker := time.NewTicker(gap) // at most one new connection per gap, across all workers
	defer ticker.Stop()
feed:
	for i := range checks {
		select {
		case <-ctx.Done():
			break feed
		case <-ticker.C:
			jobs <- i
		}
	}
	close(jobs)
	wg.Wait()
	for i := range results {
		if results[i].Observed == "" { // interrupted before this check ran
			results[i] = Result{Check: checks[i], Observed: "error", Detail: "not run (interrupted)"}
		}
	}
	return results
}

func main() {
	policyPath := flag.String("policy", "", "CSV policy file (host,port,expect[,note])")
	format := flag.String("format", "table", "output: table or json")
	timeout := flag.Duration("timeout", 2*time.Second, "per-connection timeout")
	workers := flag.Int("workers", 8, "concurrent connections (max 64)")
	rate := flag.Int("rate", 20, "new connections per second (max 200)")
	flag.Parse()

	if *policyPath == "" || (*format != "table" && *format != "json") ||
		*workers < 1 || *workers > maxWorkers || *rate < 1 || *rate > 200 {
		flag.Usage()
		os.Exit(2)
	}
	f, err := os.Open(*policyPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	checks, err := loadPolicy(f)
	f.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, "policy error:", err)
		os.Exit(2)
	}

	// Ctrl-C stops feeding new checks; in-flight dials finish or time out.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	results := run(ctx, checks, *workers, *timeout, time.Second/time.Duration(*rate))
	sort.SliceStable(results, func(i, j int) bool { return !results[i].Match && results[j].Match })

	mismatches := 0
	for _, r := range results {
		if !r.Match {
			mismatches++
		}
	}
	if *format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"schema_version": schemaVersion,
			"checked_utc":    time.Now().UTC().Format(time.RFC3339),
			"mismatches":     mismatches,
			"results":        results,
		})
	} else {
		fmt.Printf("%-6s %-28s %-7s %-9s %s\n", "MATCH", "TARGET", "EXPECT", "OBSERVED", "NOTE")
		for _, r := range results {
			mark := "ok"
			if !r.Match {
				mark = "FAIL"
			}
			target := net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
			fmt.Printf("%-6s %-28s %-7s %-9s %s\n", mark, target, r.Expect, r.Observed, r.Note)
		}
		fmt.Fprintf(os.Stderr, "%d check(s), %d mismatch(es)\n", len(results), mismatches)
	}
	if mismatches > 0 {
		os.Exit(1)
	}
}
