package main

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoadPolicyRejectsRangesAndBadRows(t *testing.T) {
	bad := []string{
		"host,port,expect\n10.0.0.0/24,22,open\n",
		"host,port,expect\n10.0.0.1,70000,open\n",
		"host,port,expect\n10.0.0.1,22,maybe\n",
		"host,port,expect\n10.0.0.1,22,open\n10.0.0.1,22,closed\n",
		"wrong,header\n",
	}
	for _, in := range bad {
		if _, err := loadPolicy(strings.NewReader(in)); err == nil {
			t.Errorf("expected error for %q", in)
		}
	}
}

func TestProbeAgainstLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("cannot listen on loopback:", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port

	// Grab a free port, then close it so connecting to it is refused.
	tmp, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := tmp.Addr().(*net.TCPAddr).Port
	tmp.Close()

	policy := "host,port,expect,note\n" +
		"127.0.0.1," + strconv.Itoa(openPort) + ",open,listener\n" +
		"127.0.0.1," + strconv.Itoa(closedPort) + ",closed,nothing here\n" +
		"localhost," + strconv.Itoa(closedPort) + ",open,expected but missing\n"
	checks, err := loadPolicy(strings.NewReader(policy))
	if err != nil {
		t.Fatal(err)
	}
	results := run(context.Background(), checks, 4, time.Second, time.Millisecond)
	if results[0].Observed != "open" || !results[0].Match {
		t.Fatalf("open port: got %+v", results[0])
	}
	if results[1].Observed != "closed" || !results[1].Match {
		t.Fatalf("closed port: got %+v", results[1])
	}
	if results[2].Match {
		t.Fatalf("expected mismatch for an open expectation on a closed port: %+v", results[2])
	}
}
