package client

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ErrWebhook says that a message is not from Wardreeve, or not of these minutes. Answer it with 400.
var ErrWebhook = errors.New("wardreeve: the message of the webhook is not genuine")

// Event is what a webhook tells. Delivery is at least once: ignore an ID that you have seen.
type Event struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"` // such as user.created
	At      time.Time       `json:"at"`
	Actor   string          `json:"actor"`  // who did it
	Target  string          `json:"target"` // what it was done to
	Outcome string          `json:"outcome"`
	Data    json.RawMessage `json:"data"`
}

// Webhook reads a message of a webhook. secret is the one that was shown when the webhook was made
// (whsec_...); body is the request's body, as it came.
func Webhook(secret string, h http.Header, body []byte) (e Event, err error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil || len(key) == 0 {
		return e, errors.New("wardreeve: this is no secret of a webhook")
	}
	at := h.Get("Webhook-Timestamp")
	sec, err := strconv.ParseUint(at, 10, 40)
	if d := time.Now().Unix() - int64(sec); err != nil || d > 300 || d < -300 {
		return e, ErrWebhook
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(h.Get("Webhook-Id") + "." + at + "."))
	m.Write(body)
	want := []byte("v1," + base64.StdEncoding.EncodeToString(m.Sum(nil)))
	for _, s := range strings.Fields(h.Get("Webhook-Signature")) { // two while a secret changes
		if hmac.Equal([]byte(s), want) {
			if json.Unmarshal(body, &e) != nil || e.Type == "" {
				return Event{}, ErrWebhook
			}
			return e, nil
		}
	}
	return e, ErrWebhook
}
