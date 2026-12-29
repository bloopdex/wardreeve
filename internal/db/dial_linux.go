package db

import (
	"strings"
	"syscall"
)

// unanswered limits how long data that was sent may go without confirmation. Without it the system
// goes on for about a quarter of an hour, and keep-alive does not work meanwhile.
func unanswered(network, _ string, c syscall.RawConn) (err error) {
	if !strings.HasPrefix(network, "tcp") {
		return nil
	}
	const userTimeout = 0x12 // TCP_USER_TIMEOUT, which the package syscall does not name
	if wrong := c.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, userTimeout, int(silence.Milliseconds()))
	}); wrong != nil {
		return wrong
	}
	return err
}
