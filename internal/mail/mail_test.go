package mail

import (
	"bufio"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/url"
	"strings"
	"testing"
)

// server is a mail server that answers a command with what it is told to, and hangs up where that is "-".
func server(t *testing.T, answers map[string]string) (at *url.URL, got <-chan string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	letters := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "220 mail.test\r\n")
		for r := bufio.NewReader(c); ; {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			verb, _, _ := strings.Cut(strings.TrimSpace(line), " ")
			answer := answers[verb]
			if answer == "-" {
				return
			} else if answer == "" {
				answer = "250 yes"
			}
			if verb == "DATA" {
				io.WriteString(c, "354 go on\r\n")
				var b strings.Builder
				for line, _ = r.ReadString('\n'); line != ".\r\n" && line != ""; line, _ = r.ReadString('\n') {
					b.WriteString(line)
				}
				letters <- b.String()
			}
			io.WriteString(c, answer+"\r\n")
		}
	}()
	return &url.URL{Scheme: "smtp", Host: l.Addr().String()}, letters
}

func TestSMTP(t *testing.T) {
	letter := Message{Kind: "email", To: "ada@acme.test", Subject: "Ihr Code für Ä", Body: "Grüße\n\n    123456\n.\nEnde"}
	at, got := server(t, nil)
	if err := (SMTP{URL: at, From: "Acme <id@acme.test>"}).Send(t.Context(), letter); err != nil {
		t.Fatal(err)
	}
	m, err := mail.ReadMessage(strings.NewReader(<-got))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(quotedprintable.NewReader(m.Body))
	subject, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if text := strings.ReplaceAll(string(body), "\r\n", "\n"); err != nil || subject != letter.Subject || !strings.HasPrefix(text, "Grüße\n\n    123456\n") || !strings.HasSuffix(strings.TrimSpace(text), "Ende") || m.Header.Get("To") != letter.To {
		t.Errorf("%v %q %q %v", err, subject, body, m.Header)
	}

	// The server has the letter, and hangs up instead of saying goodbye: sent again, it would arrive twice.
	at, got = server(t, map[string]string{"QUIT": "-"})
	if err := (SMTP{URL: at, From: "id@acme.test"}).Send(t.Context(), letter); err != nil || <-got == "" {
		t.Error("a letter that was taken counts as not sent:", err)
	}
	for _, verb := range []string{"MAIL", "RCPT", "DATA"} {
		at, _ = server(t, map[string]string{verb: "451 later"})
		if err := (SMTP{URL: at, From: "id@acme.test"}).Send(t.Context(), letter); err == nil {
			t.Error("a letter that was refused counts as sent after", verb)
		}
	}
	at, _ = server(t, nil)
	if err := (SMTP{URL: at, From: "id@acme.test"}).Send(t.Context(), Message{To: "ada@acme.test>\r\nRCPT TO:<eve@evil.test"}); err == nil {
		t.Error("an address with a line of its own")
	}
}
