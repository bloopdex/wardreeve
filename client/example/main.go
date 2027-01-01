// Command example is a small application: people sign in with Wardreeve, and Wardreeve decides who may see
// which document. Its settings come from the environment; see sdk/README.md.
package main

import (
	"cmp"
	"crypto/rand"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/bloopdex/wardreeve/client"
)

// Sessions and documents live in memory here; keep them in your database.
type session struct {
	login *client.Login
	who   client.Identity
}

type document struct {
	Title string `json:"title"`
}

type app struct {
	*client.Client
	address string

	mu        sync.Mutex
	sessions  map[string]session
	documents map[string]document
}

func main() {
	a := &app{address: os.Getenv("APP_ADDRESS"), sessions: map[string]session{}, documents: map[string]document{}}
	var err error
	a.Client, err = client.New(os.Getenv("WARDREEVE_ISSUER"), client.Options{ClientID: os.Getenv("WARDREEVE_CLIENT_ID"), ClientSecret: os.Getenv("WARDREEVE_CLIENT_SECRET"), Audience: os.Getenv("WARDREEVE_AUDIENCE"),
		Agent: os.Getenv("WARDREEVE_AGENT")})
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("Hello " + cmp.Or(a.session(r).who.Username, "stranger")))
	})
	http.HandleFunc("GET /login", a.login)
	http.HandleFunc("GET /callback", a.callback)
	http.HandleFunc("GET /logout", func(w http.ResponseWriter, r *http.Request) {
		a.end(func(id string, _ session) bool { return id == cookie(r) })
		http.Redirect(w, r, a.SignOutURL(a.address+"/"), http.StatusSeeOther)
	})
	http.HandleFunc("POST /signed-out", a.signedOut)
	http.HandleFunc("GET /documents", a.signedIn(a.list))
	http.HandleFunc("POST /documents", a.signedIn(a.create))
	http.HandleFunc("GET /documents/{id}", a.signedIn(a.read))
	// The same for programs that bring an access token.
	http.Handle("GET /api/documents/{id}", a.Authenticate(a.Authorize("read", func(r *http.Request) (client.Resource, error) { return resource(r.PathValue("id")), nil }, http.HandlerFunc(a.show))))
	u, _ := url.Parse(a.address)
	log.Fatal(http.ListenAndServe(cmp.Or(os.Getenv("APP_LISTEN"), u.Host), nil)) // behind a proxy they differ
}

func resource(id string) client.Resource { return client.Resource{Type: "docs.document", ID: id} }

func cookie(r *http.Request) string {
	if c, err := r.Cookie("session"); err == nil {
		return c.Value
	}
	return ""
}

func (a *app) session(r *http.Request) session {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sessions[cookie(r)]
}

func (a *app) begin(w http.ResponseWriter, s session) {
	id := rand.Text()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sessions[id] = s
	http.SetCookie(w, &http.Cookie{Name: "session", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: strings.HasPrefix(a.address, "https:")})
}

func (a *app) end(which func(string, session) bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, s := range a.sessions {
		if which(id, s) {
			delete(a.sessions, id)
		}
	}
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	to, l := a.Begin(client.LoginOptions{Redirect: a.address + "/callback"})
	a.begin(w, session{login: &l})
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (a *app) callback(w http.ResponseWriter, r *http.Request) {
	s := a.session(r)
	a.end(func(id string, _ session) bool { return id == cookie(r) })
	if s.login == nil {
		http.Error(w, "Please start again.", http.StatusBadRequest)
		return
	}
	who, _, err := a.Finish(r.Context(), *s.login, r.URL.Query())
	if err != nil {
		log.Print(err)
		http.Error(w, "You are not signed in.", http.StatusForbidden)
		return
	}
	a.begin(w, session{who: who}) // a new ID, so that nobody can prepare one
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// signedOut hears from Wardreeve when a session ended elsewhere.
func (a *app) signedOut(w http.ResponseWriter, r *http.Request) {
	sid, subject, err := a.SignedOut(r.Context(), r.PostFormValue("logout_token"))
	if err != nil {
		http.Error(w, "", http.StatusBadRequest)
		return
	}
	a.end(func(_ string, s session) bool {
		return s.login == nil && (sid != "" && s.who.Session == sid || sid == "" && s.who.Subject == subject)
	})
	w.Header().Set("Cache-Control", "no-store")
}

func (a *app) signedIn(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		who := a.session(r).who.Subject
		if who == "" {
			http.Error(w, "Please sign in.", http.StatusUnauthorized)
			return
		}
		next(w, r, who)
	}
}

func (a *app) list(w http.ResponseWriter, r *http.Request, who string) {
	may, err := a.ListObjects(r.Context(), client.Question{Principal: who, Action: "read", Resource: resource("*")})
	if err != nil {
		http.Error(w, "Access cannot be decided right now.", http.StatusServiceUnavailable)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []document{}
	for id, d := range a.documents {
		if yes, _ := may.Allows(client.Ref{Type: "docs.document", ID: id}); yes { // where policies need attributes, ask Check if it is not sure
			out = append(out, d)
		}
	}
	json.NewEncoder(w).Encode(out)
}

func (a *app) create(w http.ResponseWriter, r *http.Request, who string) {
	id := rand.Text()
	if _, err := a.Write(r.Context(), "docs", []client.Tuple{{Object: client.Ref{Type: "docs.document", ID: id}, Relation: "owner", Subject: client.Subject{Type: "user", ID: who}}}, nil); err != nil {
		http.Error(w, "The document was not created.", http.StatusServiceUnavailable)
		return
	}
	a.mu.Lock()
	a.documents[id] = document{r.PostFormValue("title")}
	a.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{"id": id})
}

func (a *app) read(w http.ResponseWriter, r *http.Request, who string) {
	if d, err := a.Check(r.Context(), client.Question{Principal: who, Action: "read", Resource: resource(r.PathValue("id"))}); err != nil || !d.Allowed {
		http.Error(w, "You may not see this.", http.StatusForbidden)
		return
	}
	a.show(w, r)
}

func (a *app) show(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	json.NewEncoder(w).Encode(a.documents[r.PathValue("id")])
}
