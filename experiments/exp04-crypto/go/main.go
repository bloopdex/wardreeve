// EXP-04 (research only): cost of password hashing and token signatures.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
)

func bench(name string, n int, f func()) {
	f()
	var d []time.Duration
	for range n {
		t := ticks()
		f()
		d = append(d, since(t))
	}
	slices.Sort(d)
	fmt.Printf("%-34s p50 %9.1f us  p95 %9.1f us\n", name, float64(d[n/2].Nanoseconds())/1000, float64(d[n*95/100].Nanoseconds())/1000)
}

func main() {
	salt := make([]byte, 16)
	for _, p := range [][3]uint32{{19, 2, 1}, {46, 1, 1}, {64, 3, 1}, {64, 3, 4}} {
		hash := func() { argon2.IDKey([]byte("correct horse battery"), salt, p[1], p[0]*1024, uint8(p[2]), 32) }
		bench(fmt.Sprintf("argon2id m=%dMiB t=%d p=%d", p[0], p[1], p[2]), 30, hash)
	}
	var n atomic.Int64
	stop := time.Now().Add(4 * time.Second)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for time.Now().Before(stop) {
				argon2.IDKey([]byte("x"), salt, 2, 19*1024, 1, 32)
				n.Add(1)
			}
		})
	}
	wg.Wait()
	fmt.Printf("argon2id 19MiB/2/1, 16 threads: %d hashes/s\n", n.Load()/4)
	h := sha256.Sum256([]byte("header.payload"))
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	rs, _ := rsa.SignPKCS1v15(nil, rk, crypto.SHA256, h[:])
	bench("RS256 sign (2048)", 1000, func() { rsa.SignPKCS1v15(nil, rk, crypto.SHA256, h[:]) })
	bench("RS256 verify", 1000, func() { rsa.VerifyPKCS1v15(&rk.PublicKey, crypto.SHA256, h[:], rs) })
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	es, _ := ecdsa.SignASN1(rand.Reader, ek, h[:])
	bench("ES256 sign", 1000, func() { ecdsa.SignASN1(rand.Reader, ek, h[:]) })
	bench("ES256 verify", 1000, func() { ecdsa.VerifyASN1(&ek.PublicKey, h[:], es) })
	pub, dk, _ := ed25519.GenerateKey(rand.Reader)
	ds := ed25519.Sign(dk, h[:])
	bench("EdDSA sign", 1000, func() { ed25519.Sign(dk, h[:]) })
	bench("EdDSA verify", 1000, func() { ed25519.Verify(pub, h[:], ds) })
}
