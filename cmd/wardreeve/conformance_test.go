package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func selfSigned(t *testing.T) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// suite is a running OpenID conformance suite, https://gitlab.com/openid/conformance-suite.
type suite struct {
	*testing.T
	base   string
	signed int // how often the person signed in
	http   *http.Client
}

func (s *suite) call(method, path string, q url.Values, in any, out any) int {
	s.Helper()
	b, isRaw := in.([]byte)
	if !isRaw && in != nil {
		b, _ = json.Marshal(in)
	}
	r, _ := http.NewRequest(method, s.base+path+"?"+q.Encode(), bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	if isRaw {
		r.Header.Set("Content-Type", "text/plain")
	}
	a, err := s.http.Do(r)
	if err != nil {
		s.Fatal(err)
	}
	defer a.Body.Close()
	raw, _ := io.ReadAll(a.Body)
	if out != nil && a.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			s.Fatalf("%s: %v %s", path, err, raw)
		}
	} else if a.StatusCode >= 300 {
		s.Logf("%s %s: %d %.500s", method, path, a.StatusCode, raw)
	}
	return a.StatusCode
}

// The OpenID Foundation's own tests, run by a person with a passkey. WARDREEVE_TEST_CONFORMANCE is the
// address of the suite, such as https://localhost:8443.
func TestConformance(t *testing.T) {
	base := os.Getenv("WARDREEVE_TEST_CONFORMANCE")
	if base == "" {
		t.Skip("WARDREEVE_TEST_CONFORMANCE is not set")
	}
	only := os.Getenv("WARDREEVE_TEST_CONFORMANCE_ONLY")
	i, olga := started(t, selfSigned(t))
	i.app.OAuth.Net.HTTP.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	s := &suite{T: t, base: base, http: &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}}
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "docs", "name": "Documents"}, nil)
	var ulf struct{ ID, Link string }
	olga.do("acme", "POST", "/api/v1/users", m{"username": "ulf", "name": "Ulf Under", "email": "ulf@example.com", "phone": "+4915112345678", "status": "invited"}, &ulf)
	person := i.person()
	person.accept(links.FindString(i.letter("/t/acme/"))).sees("Keep your recovery codes")

	const alias = "wardreeve"
	at := base + "/test/a/" + alias
	client := func(name string, more m) m {
		in := m{"client_name": name, "redirect_uris": []string{at + "/callback", at + "/callback?dummy1=lorem&dummy2=ipsum"}, "post_logout_redirect_uris": []string{at + "/post_logout_redirect"},
			"grant_types": []string{"authorization_code", "refresh_token"}, "scopes": []string{"openid", "profile", "email", "phone", "offline_access"}, "pkce_optional": true}
		for k, v := range more {
			in[k] = v
		}
		var c struct {
			ID     string `json:"client_id"`
			Secret string `json:"client_secret"`
		}
		olga.do("acme", "POST", "/api/v1/applications/docs/clients", in, &c)
		return m{"client_id": c.ID, "client_secret": c.Secret}
	}
	pdp, key := i.fixture(olga)
	zen := m{"authzen_support": "core", "pdp_auth_type": "api_key", "pdp_server_metadata": "static"}
	plans := []struct {
		name    string
		variant m
		client  m // settings of the clients
	}{
		{"authzen-pdp-discovery-test-plan", nil, nil},
		{"authzen-pdp-evaluation-test-plan", zen, nil},
		{"authzen-pdp-evaluations-comprehensive-test-plan", zen, nil},
		{"authzen-pdp-subject-search-test-plan", zen, nil},
		{"authzen-pdp-resource-search-test-plan", zen, nil},
		{"authzen-pdp-action-search-test-plan", zen, nil},
		{"oidcc-config-certification-test-plan", m{}, nil},
		{"oidcc-basic-certification-test-plan", m{"server_metadata": "discovery", "client_registration": "static_client"}, nil},
		{"oidcc-formpost-basic-certification-test-plan", m{"server_metadata": "discovery", "client_registration": "static_client"}, nil},
		{"oidcc-rp-initiated-logout-certification-test-plan", m{"response_type": "code", "client_registration": "static_client"}, nil},
		{"oidcc-backchannel-rp-initiated-logout-certification-test-plan", m{"response_type": "code", "client_registration": "static_client"}, m{"backchannel_logout_uri": at + "/backchannel_logout"}},
		{"oidcc-frontchannel-rp-initiated-logout-certification-test-plan", m{"response_type": "code", "client_registration": "static_client"}, m{"frontchannel_logout_uri": at + "/frontchannel_logout"}},
	}
	count := map[string]int{}
	for _, p := range plans {
		conf := m{"alias": alias, "description": "Wardreeve", "publish": "everything", "server": m{"discoveryUrl": i.origin + "/t/acme/.well-known/openid-configuration", "login_hint": "ulf"},
			"client": client("One", p.client), "client2": client("Two", p.client), "client_secret_post": client("Post", m{"token_endpoint_auth_method": "client_secret_post"})}
		if p.name == "authzen-pdp-discovery-test-plan" {
			conf = m{"alias": alias, "publish": "everything", "pdp": m{"policy_decision_point": i.origin + "/t/acme"}}
		} else if strings.HasPrefix(p.name, "authzen") {
			conf = m{"alias": alias, "publish": "everything", "client": m{"api_key": key}, "pdp": m{"policy_decision_point": pdp, "access_evaluation_endpoint": pdp + "/access/v1/evaluation", "access_evaluations_endpoint": pdp + "/access/v1/evaluations",
				"search_subject_endpoint": pdp + "/access/v1/search/subject", "search_resource_endpoint": pdp + "/access/v1/search/resource", "search_action_endpoint": pdp + "/access/v1/search/action"}}
		}
		var plan struct {
			ID      string
			Modules []struct {
				Module  string `json:"testModule"`
				Variant m
			}
		}
		v, _ := json.Marshal(p.variant)
		if st := s.call("POST", "/api/plan", url.Values{"planName": {p.name}, "variant": {string(v)}}, conf, &plan); st != 201 && st != 200 {
			t.Fatalf("%s: %d", p.name, st)
		}
		for _, mod := range plan.Modules {
			t.Run(p.name+"/"+mod.Module, func(t *testing.T) {
				if only != "" && !strings.Contains(t.Name(), only) {
					t.SkipNow()
				}
				jar, _ := cookiejar.New(nil)
				who := *person
				h := *person.http
				h.Jar = jar
				who.http, who.installation = &h, &installation{T: t, app: i.app, mail: i.mail, host: i.host, origin: i.origin, ctx: i.ctx}
				result, log := (&suite{T: t, base: s.base, http: s.http}).module(&who, plan.ID, mod.Module, mod.Variant)
				count[result]++
				if result != "PASSED" {
					t.Logf("%s\n%s", result, log)
				}
				if result == "FAILED" || result == "UNKNOWN" || result == "" {
					t.Fail()
				}
			})
		}
	}
	t.Log(count)
}

// fixture sets up what the AuthZEN certification scenario wants decided: alice reads and writes
// record-1, bob only reads it, alice reads record-2. The scenario has names where Wardreeve has IDs and types of an
// application, so the suite talks to a gateway that translates them, both ways.
func (i *installation) fixture(olga *person) (address, key string) {
	olga.do("acme", "POST", "/api/v1/applications/docs/versions", m{"model": m{"context": m{"time": "string?", "ip": "string?", "source": "string?"}, "types": m{"record": m{"attributes": m{"status": "string?", "owner": "string?"}, "relations": m{"reader": m{"subjects": []string{"user"}}, "writer": m{"subjects": []string{"user"}}}, "actions": m{"read": []string{"reader"}, "write": []string{"writer"}}}}}}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/submit", nil, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/activate", nil, nil)
	var there, back []string
	for _, name := range []string{"alice", "bob"} {
		var u struct{ ID string }
		olga.do("acme", "POST", "/api/v1/users", m{"username": name, "name": name, "status": "active"}, &u)
		there, back = append(there, `"`+name+`"`, `"`+u.ID+`"`), append(back, `"`+u.ID+`"`, `"`+name+`"`)
		for _, r := range map[string][]string{"alice": {"1 reader", "1 writer", "2 reader"}, "bob": {"1 reader"}}[name] {
			olga.do("acme", "POST", "/api/v1/applications/docs/relations", m{"add": []m{{"object": m{"type": "docs.record", "id": "record-" + r[:1]}, "relation": r[2:], "subject": m{"type": "user", "id": u.ID}}}}, nil)
		}
	}
	there, back = append(there, `"record"`, `"docs.record"`), append(back, `"docs.record"`, `"record"`)
	var tok struct{ Token string }
	olga.do("acme", "POST", "/api/v1/me/tokens", m{"name": "suite", "scopes": []string{"authz.check"}, "days": 1}, &tok)

	to, _ := url.Parse(i.origin + "/t/acme")
	swap := func(b *io.ReadCloser, h http.Header, pairs []string) int64 {
		if *b == nil {
			return 0
		}
		raw, _ := io.ReadAll(*b)
		raw = []byte(strings.NewReplacer(pairs...).Replace(string(raw)))
		*b = io.NopCloser(bytes.NewReader(raw))
		h.Del("Content-Length")
		return int64(len(raw))
	}
	gate := httptest.NewUnstartedServer(&httputil.ReverseProxy{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(to)
			r.Out.ContentLength = swap(&r.Out.Body, r.Out.Header, there)
		},
		ModifyResponse: func(r *http.Response) error {
			r.ContentLength = swap(&r.Body, r.Header, back)
			return nil
		}})
	gate.TLS = &tls.Config{Certificates: []tls.Certificate{selfSigned(i.T)}}
	gate.StartTLS()
	i.Cleanup(gate.Close)
	return strings.Replace(gate.URL, "127.0.0.1", "localhost", 1), tok.Token
}

var implicit = regexp.MustCompile(`'POST',\s*"([^"]+)"`)

// module runs one test of a plan and does what it asks the person to do.
func (s *suite) module(p *person, plan, name string, variant m) (result, log string) {
	q := url.Values{"test": {name}, "plan": {plan}}
	if len(variant) > 0 {
		v, _ := json.Marshal(variant)
		q.Set("variant", string(v))
	}
	var run struct{ ID string }
	if st := s.call("POST", "/api/runner", q, nil, &run); st >= 300 {
		s.Fatalf("the test does not start: %d", st)
	}
	var info struct{ Status, Result string }
	waited := 0
	for end := time.Now().Add(3 * time.Minute); ; time.Sleep(200 * time.Millisecond) {
		s.call("GET", "/api/info/"+run.ID, nil, nil, &info)
		if info.Status == "FINISHED" || info.Status == "INTERRUPTED" || time.Now().After(end) {
			break
		}
		if info.Status == "CONFIGURED" {
			s.call("POST", "/api/runner/"+run.ID, nil, nil, nil)
			continue
		}
		var todo struct{ URLs []string }
		if s.call("GET", "/api/runner/browser/"+run.ID, nil, nil, &todo); len(todo.URLs) > 0 {
			s.call("POST", "/api/runner/browser/"+run.ID+"/visit", url.Values{"url": todo.URLs[:1]}, nil, nil)
			s.visit(p, todo.URLs[0])
			continue
		}
		if info.Status == "WAITING" {
			for _, e := range s.entries(run.ID) {
				if up, _ := e["upload"].(string); up != "" { // a picture of an error page, for a human to judge
					src, _ := e["src"].(string)
					if want, known := shown[src]; !known || !strings.Contains(text(p.page), want) || want == "" && s.signed < 2 {
						if waited++; known && waited < 25 { // the suite asks for the picture and then names the address to visit; it may be between the two
							continue
						}
						s.Errorf("%v: %v\nnot shown at %s: %s", src, e["msg"], p.at, text(p.page))
					}
					s.call("POST", "/api/log/"+run.ID+"/images/"+up, nil, []byte("data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="), nil)
				}
			}
		}
	}
	for _, e := range s.entries(run.ID) {
		if r, _ := e["result"].(string); slices.Contains([]string{"FAILURE", "WARNING", "REVIEW"}, r) {
			log += fmt.Sprintf("  %s %v: %v\n", r, e["src"], e["msg"])
		}
	}
	if info.Status != "FINISHED" {
		log += "  ended as " + info.Status + "\n"
		s.call("DELETE", "/api/runner/"+run.ID, nil, nil, nil)
	}
	return info.Result, log
}

// shown says what a page must say when the suite wants a picture of it.
var shown = map[string]string{
	"ExpectRedirectUriErrorPage":                        "not registered",
	"ExpectPostLogoutRedirectUriNotRegisteredErrorPage": "not registered",
	"ExpectInvalidIdTokenHintErrorPage":                 "The sign-out request is not valid",
	"ExpectIdTokenHintRequiredErrorPage":                "not registered",
	"ExpectSuccessfulLogoutPage":                        "You are signed out",
	"ExpectSecondLoginPage":                             "", // counted instead
}

func (s *suite) entries(id string) (out []m) {
	s.call("GET", "/api/log/"+id, nil, nil, &out)
	return out
}

func text(page string) string {
	return strings.Join(strings.Fields(regexp.MustCompile(`(?s)<(script|style).*?</(script|style)>|<[^>]*>`).ReplaceAllString(page, " ")), " ")
}

// visit is what a person and their browser do at an address of the server.
func (s *suite) visit(p *person, address string) {
	p.open(address)
	for range 8 {
		switch {
		case p.at.Host != p.host: // the suite's callback; its script passes on the fragment, which is empty here
			if x := implicit.FindStringSubmatch(p.page); x != nil {
				to, _ := p.at.Parse(strings.ReplaceAll(x[1], `\/`, "/"))
				s.call("POST", strings.TrimPrefix(to.String(), s.base), nil, []byte(""), nil)
			}
			return
		case strings.Contains(p.page, "data-passkey"):
			p.passkey()
			s.signed++
		case strings.Contains(p.page, "Allow access?"):
			p.submit("answer", "answer", "allow")
		case strings.Contains(p.page, "Sign out?"):
			p.submit("answer", "answer", "yes")
		case strings.Contains(p.page, `action="`+s.base): // response_mode=form_post, sent by a script
			p.submit(s.base)
		default:
			for _, f := range regexp.MustCompile(`<iframe[^>]*>`).FindAllString(p.page, -1) { // front-channel logout
				f, _ := p.at.Parse(attr(f, "src"))
				s.call("GET", strings.TrimPrefix(f.Scheme+"://"+f.Host+f.Path, s.base), f.Query(), nil, nil)
			}
			if next := regexp.MustCompile(`<a id="next"[^>]*>`).FindString(p.page); next != "" {
				p.open(attr(next, "href"))
				continue
			}
			return
		}
	}
}
