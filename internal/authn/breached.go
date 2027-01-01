package authn

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
)

// Breached asks a list of passwords from data breaches about one. The list learns only the first five
// characters of its SHA-1 hash, which hundreds of others share, and the answer is padded, so that its
// length tells nothing either. Any server that answers like the range search of Have I Been Pwned will do,
// also a copy in one's own network.
type Breached struct {
	URL string // the five characters are appended
	Do  func(*http.Request) (int, http.Header, []byte, error)
}

func (b *Breached) has(ctx context.Context, password string) (bool, error) {
	sum := sha1.Sum([]byte(password)) // how the list is made; nothing is protected by it
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.URL+h[:5], nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Add-Padding", "true")
	status, _, body, err := b.Do(req)
	if e := (*url.Error)(nil); errors.As(err, &e) {
		err = e.Err // it names the address, and with it a part of the hash, which would be in the log beside the person
	}
	if err != nil {
		return false, err
	}
	if status != http.StatusOK {
		return false, fmt.Errorf("status %d", status)
	}
	for s := bufio.NewScanner(bytes.NewReader(body)); s.Scan(); {
		if tail, count, ok := strings.Cut(strings.TrimSpace(s.Text()), ":"); ok && strings.EqualFold(tail, h[5:]) {
			return strings.TrimLeft(count, "0") != "", nil // padding has the count 0
		}
	}
	return false, nil
}

// CheckBreached refuses a password that is known from a breach (NIST SP 800-63B-4, 3.1.1.2). It is asked
// before a transaction begins, because the list answers at its own pace. If it does not answer, the
// password passes: the built-in list is still applied, and nobody is kept from changing a password that leaked.
func (s *Service) CheckBreached(ctx context.Context, password string) error {
	if s.Breached == nil || len(password) > maxPassword {
		return nil
	}
	soon, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	bad, err := s.Breached.has(soon, password)
	if err != nil {
		slog.WarnContext(ctx, "the list of breached passwords did not answer", "error", err)
		return nil
	}
	if bad {
		return authz.Invalid{Msg: "This password is known from a data breach, at whatever service that was. Choose another one, and do not use this one anywhere."}
	}
	return nil
}
