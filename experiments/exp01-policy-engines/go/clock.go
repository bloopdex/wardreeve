package main

import (
	"syscall"
	"time"
	"unsafe"
)

// time.Now advances in ~0.5 ms steps on Windows, too coarse for these calls; use the performance counter.
var qpc, qpf = func() (*syscall.LazyProc, int64) {
	k := syscall.NewLazyDLL("kernel32.dll")
	var f int64
	k.NewProc("QueryPerformanceFrequency").Call(uintptr(unsafe.Pointer(&f)))
	return k.NewProc("QueryPerformanceCounter"), f
}()

func ticks() int64 {
	var c int64
	qpc.Call(uintptr(unsafe.Pointer(&c)))
	return c
}
func since(t int64) time.Duration { return time.Duration((ticks() - t) * 1e9 / qpf) }
