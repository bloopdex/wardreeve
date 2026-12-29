// Command contract runs the tests of a client library against the shared cases:
//
//	go run ./sdk/contract DIRECTORY COMMAND [ARGUMENTS]
//
// The command finds the cases at $WARDREEVE_CONTRACT/cases.
package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sync"

	"github.com/bloopdex/wardreeve/internal/contract"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "Usage: contract DIRECTORY COMMAND [ARGUMENTS]")
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	base := "http://" + ln.Addr().String()
	server := sync.OnceValue(func() http.Handler { return contract.New(base) }) // late, because its tokens expire while a compiler runs
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { server().ServeHTTP(w, r) }))
	c := exec.Command(os.Args[2], os.Args[3:]...)
	c.Dir, c.Env, c.Stdout, c.Stderr = os.Args[1], append(os.Environ(), "WARDREEVE_CONTRACT="+base), os.Stdout, os.Stderr
	err = c.Run()
	var x *exec.ExitError
	if errors.As(err, &x) {
		os.Exit(x.ExitCode())
	} else if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
