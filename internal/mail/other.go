package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Dir writes messages as files into a directory, for tests and development.
type Dir string

func (d Dir) Send(_ context.Context, m Message) error {
	if err := os.MkdirAll(string(d), 0o700); err != nil {
		return err
	}
	name := filepath.Join(string(d), fmt.Sprintf("%d-%s", time.Now().UnixNano(), m.Kind))
	if err := os.WriteFile(name, SMTP{From: "wardreeve@localhost"}.Format(m), 0o600); err != nil {
		return err
	}
	return os.Rename(name, name+".txt") // whoever watches the directory sees whole messages
}

// Gateway sends text messages through an HTTP service: a JSON POST with to and text.
type Gateway struct {
	URL, Token string
	Do         func(*http.Request) (int, http.Header, []byte, error)
}

func (g Gateway) Send(ctx context.Context, m Message) error {
	body, _ := json.Marshal(map[string]string{"to": m.To, "text": m.Body})
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, g.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	if g.Token != "" {
		r.Header.Set("Authorization", "Bearer "+g.Token)
	}
	status, _, _, err := g.Do(r)
	if err == nil && (status < 200 || status > 299) {
		err = fmt.Errorf("the SMS gateway answered with status %d", status)
	}
	return err
}
