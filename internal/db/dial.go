package db

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

const (
	patience = 3 * time.Second  // for the start of a transaction, which is no work for a database that is there
	connect  = 5 * time.Second  // for each address of the database
	briefly  = 1 * time.Second  // for an address that did not answer the last time
	turn     = 3 * time.Second  // for a free connection. With more work than can be done, some of it is refused soon instead of all of it too late
	silence  = 10 * time.Second // after which the network counts a machine as gone
)

// dialer notices a machine that is gone without saying so, for connections that wait for an answer.
var dialer = &net.Dialer{Control: unanswered, KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 5 * time.Second, Interval: time.Second, Count: 5}}

var silent sync.Map // the addresses that did not answer when they were last asked

// dial does not wait again and again for a machine that is gone, while another one of the addresses would answer.
func dial(ctx context.Context, network, address string) (net.Conn, error) {
	if _, again := silent.Load(address); again {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, briefly)
		defer cancel()
	}
	c, err := dialer.DialContext(ctx, network, address)
	var e net.Error
	if errors.As(err, &e) && e.Timeout() {
		silent.Store(address, true)
	} else if err == nil {
		silent.Delete(address)
	}
	return c, err
}
