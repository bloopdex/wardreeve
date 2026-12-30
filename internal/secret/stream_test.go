package secret

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
)

func sealFile(t testing.TB, b *Box, line string, plain []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := b.SealFile(&out, line)
	if err != nil {
		t.Fatal(err)
	}
	for p := plain; len(p) > 0; { // in pieces of odd sizes
		n := min(len(p), 7001)
		w.Write(p[:n])
		p = p[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func openFile(b *Box, file []byte) (string, []byte, error) {
	line, r, err := b.OpenFile(bufio.NewReader(bytes.NewReader(file)))
	if err != nil {
		return "", nil, err
	}
	plain, err := io.ReadAll(r)
	return line, plain, err
}

func TestFiles(t *testing.T) {
	old, now := NewKey(), NewKey()
	b, _ := NewBox(old)
	both, _ := NewBox(now, old)
	other, _ := NewBox(now)
	for _, size := range []int{0, 1, piece - 1, piece, piece + 1, 3*piece + 5} {
		plain := bytes.Repeat([]byte("0123456789abcdef!"), size/17+1)[:size]
		file := sealFile(t, b, `{"n":1}`, plain)
		if line, got, err := openFile(both, file); err != nil || line != `{"n":1}` || !bytes.Equal(got, plain) {
			t.Fatal(size, line, err)
		}
		if _, _, err := openFile(other, file); err == nil || !strings.Contains(err.Error(), "not configured") {
			t.Error("another key:", err)
		}
		head := len(magic) + 8 + 36
		bad := map[string][]byte{"longer": append(bytes.Clone(file), 0), "shorter": file[:len(file)-1], "the line changed": bytes.Replace(file, []byte(`"n":1`), []byte(`"n":2`), 1)}
		if size > piece {
			bad["cut between pieces"] = file[:head+piece+16]
			bad["a piece missing"] = append(bytes.Clone(file[:head]), file[head+piece+16:]...)
		}
		if size > 2*piece {
			swapped := bytes.Clone(file)
			copy(swapped[head:], file[head+piece+16:head+2*(piece+16)])
			copy(swapped[head+piece+16:], file[head:head+piece+16])
			bad["two pieces swapped"] = swapped
		}
		for i := len(file) - 1; i > len(magic); i -= 1 + len(file)/9 {
			x := bytes.Clone(file)
			x[i] ^= 1
			if x[i] != '\n' && file[i] != '\n' {
				bad["byte "+string(rune('a'+i%26))] = x
			}
		}
		for name, x := range bad {
			if _, _, err := openFile(b, x); err == nil {
				t.Errorf("%d bytes, %s: opens", size, name)
			}
		}
	}
	if _, _, err := openFile(b, []byte("PGDMP...")); !errors.Is(err, ErrNotSealed) {
		t.Error(err)
	}
}

// A file of today opens in every later version.
func TestFileFormatIsFrozen(t *testing.T) {
	b, _ := NewBox(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	raw, _ := base64.StdEncoding.DecodeString(frozenFile)
	if line, plain, err := openFile(b, raw); err != nil || line != "about" || string(plain) != "hello" {
		t.Error(line, string(plain), err)
	}
}

const frozenFile = `d2FyZHJlZXZlLWJhY2t1cC8xCmFib3V0CnvB5AOquudF0JRr1uQJJv+/Zr+rVA4LQxSGiZfJJwzr/n09et3Efc/a4ON598F1iPojzEaQ1phv2A==`

// A backup from anywhere is opened completely as it was written, or refused.
func FuzzOpenFile(f *testing.F) {
	key := make([]byte, 32)
	b, err := NewBox(base64.StdEncoding.EncodeToString(key))
	if err != nil {
		f.Fatal(err)
	}
	plain := bytes.Repeat([]byte("wardreeve"), 9000)
	whole := sealFile(f, b, `{"n":1}`, plain)
	for _, s := range [][]byte{nil, whole, whole[:100], []byte(magic), []byte(magic + "\n{}\n")} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, file []byte) {
		if line, got, err := openFile(b, file); err == nil && (line != `{"n":1}` || !bytes.Equal(got, plain)) {
			t.Fatalf("a file that nobody wrote was opened: %q", line)
		}
	})
}
