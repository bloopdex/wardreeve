package db

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"
)

// A machine that is gone is waited for once, and found again when it is back.
func TestSilentAddress(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dialer.ControlContext = func(ctx context.Context, _, _ string, _ syscall.RawConn) error { <-ctx.Done(); return ctx.Err() }
	defer func() { dialer.ControlContext = nil }()
	try := func() (time.Duration, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*briefly)
		defer cancel()
		start := time.Now()
		c, err := dial(ctx, "tcp", l.Addr().String())
		if err == nil {
			c.Close()
		}
		return time.Since(start), err
	}
	if took, err := try(); err == nil || took < briefly*3/2 { // the whole time; on Windows a timer ends up to a millisecond early
		t.Fatalf("first: %v after %s", err, took)
	}
	if took, err := try(); err == nil || took > briefly*3/2 {
		t.Fatalf("again: %v after %s", err, took)
	}
	dialer.ControlContext = nil
	if _, err := try(); err != nil {
		t.Fatal(err)
	}
	if _, known := silent.Load(l.Addr().String()); known {
		t.Fatal("still counted as silent")
	}
}
