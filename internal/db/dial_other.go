//go:build !linux

package db

import "syscall"

// shortcut: other systems use their own limit for unanswered data, 21 seconds on Windows; servers run on Linux.
var unanswered func(network, address string, c syscall.RawConn) error
