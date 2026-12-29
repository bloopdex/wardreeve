package db

import (
	"net"
	"time"
)

const (
	patience = 3 * time.Second  // for the start of a transaction, which is no work for a database that is there
	connect  = 5 * time.Second  // for each address of the database
	turn     = 5 * time.Second  // for a free connection. With more work than can be done, some of it is refused soon instead of all of it too late
	silence  = 10 * time.Second // after which the network counts a machine as gone
)

// dialer notices a machine that is gone without saying so, for connections that wait for an answer.
var dialer = &net.Dialer{Control: unanswered, KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 5 * time.Second, Interval: time.Second, Count: 5}}
