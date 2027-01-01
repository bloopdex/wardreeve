package secret

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// Files of any size, format 1 (frozen by a test): the magic line, one line of the caller's, 4-byte master key ID,
// 32-byte salt, then pieces of 64 KiB, each with AES-256-GCM. The key is HKDF-SHA256(master, salt, "file/1/" + SHA-256 of
// the caller's line); it is used for this file only, so a counter can be the nonce. The nonce's last byte marks the last
// piece: a file that is cut, put together from others or in another order does not open (the STREAM construction).

const (
	magic = "wardreeve-backup/1\n"
	piece = 64 << 10
)

// ErrNotSealed means that the file is not one that SealFile wrote.
var ErrNotSealed = errors.New("the file is not encrypted by wardreeve backup")

func (m master) file(salt, line []byte) (cipher.AEAD, error) {
	sum := sha256.Sum256(line)
	key, err := hkdf.Key(sha256.New, m.key, salt, "file/1/"+hex.EncodeToString(sum[:]), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type counter struct {
	aead  cipher.AEAD
	nonce [12]byte
}

func (c *counter) next(last bool) []byte {
	n := c.nonce
	for i := 10; i >= 0; i-- {
		if c.nonce[i]++; c.nonce[i] != 0 {
			break
		}
	}
	if last {
		n[11] = 1
	}
	return n[:]
}

type sealer struct {
	counter
	w   io.Writer
	buf []byte
}

// SealFile encrypts what is written until Close. The line stays readable, but cannot be changed.
func (b *Box) SealFile(w io.Writer, line string) (io.WriteCloser, error) {
	if bytes.ContainsRune([]byte(line), '\n') || len(line) > 4096 {
		return nil, errors.New("secret: not one short line")
	}
	salt := random(32)
	aead, err := b.masters[0].file(salt, []byte(line))
	if err != nil {
		return nil, err
	}
	_, err = w.Write(append(append([]byte(magic+line+"\n"), b.masters[0].id[:]...), salt...))
	return &sealer{counter: counter{aead: aead}, w: w}, err
}

func (s *sealer) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if len(s.buf) == piece { // only now it is certain that this is not the last one
			if err := s.flush(false); err != nil {
				return 0, err
			}
		}
		k := min(piece-len(s.buf), len(p))
		s.buf, p = append(s.buf, p[:k]...), p[k:]
	}
	return n, nil
}

func (s *sealer) flush(last bool) error {
	_, err := s.w.Write(s.aead.Seal(nil, s.next(last), s.buf, nil))
	s.buf = s.buf[:0]
	return err
}

func (s *sealer) Close() error { return s.flush(true) }

type opener struct {
	counter
	r    *bufio.Reader
	buf  []byte
	rest []byte
	done bool
}

// OpenFile returns the line of an encrypted file and a reader of its contents. Nothing may be believed before the
// reader has come to its end without an error. ErrNotSealed: the file is something else, and r is where it was read to.
func (b *Box) OpenFile(r *bufio.Reader) (line string, plain io.Reader, err error) {
	if head, _ := r.Peek(len(magic)); string(head) != magic {
		return "", nil, ErrNotSealed
	}
	r.Discard(len(magic))
	raw, err := r.ReadBytes('\n')
	key := make([]byte, 36)
	if err == nil {
		_, err = io.ReadFull(r, key)
	}
	if err != nil {
		return "", nil, errors.New("the file is cut short")
	}
	raw = raw[:len(raw)-1]
	for _, m := range b.masters {
		if m.id == [4]byte(key[:4]) {
			aead, err := m.file(key[4:], raw)
			return string(raw), &opener{counter: counter{aead: aead}, r: r, buf: make([]byte, piece+16)}, err
		}
	}
	return "", nil, fmt.Errorf("the file needs the master key %x, which is not configured", key[:4])
}

func (o *opener) Read(p []byte) (int, error) {
	for len(o.rest) == 0 {
		if o.done {
			return 0, io.EOF
		}
		n, err := io.ReadFull(o.r, o.buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, err
		}
		_, more := o.r.Peek(1)
		o.done = more != nil
		if o.rest, err = o.aead.Open(o.buf[:0], o.next(o.done), o.buf[:n], nil); err != nil {
			return 0, errors.New("the file is cut short or was altered")
		}
	}
	n := copy(p, o.rest)
	o.rest = o.rest[n:]
	return n, nil
}
