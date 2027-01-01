package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

// TestGitHubActions lets the job that runs it sign in with the token that GitHub gives it (docs/integrations/workloads.md).
func TestGitHubActions(t *testing.T) {
	ask := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL")
	if ask == "" {
		t.Skip("not a job at GitHub that may ask for a token")
	}
	i, olga := started(t)
	issuer := i.origin + "/t/acme"
	req, _ := http.NewRequest("GET", ask+"&audience="+url.QueryEscape(issuer), nil)
	req.Header.Set("Authorization", "Bearer "+os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var got struct{ Value string }
	if json.NewDecoder(res.Body).Decode(&got); res.StatusCode != 200 || got.Value == "" {
		t.Fatal("GitHub gave no token: ", res.Status)
	}

	// The console writes the subject in these two ways (proof in console/src/pure.ts). Which one counts, GitHub decides by the age of the repository.
	owner, repo, _ := strings.Cut(os.Getenv("GITHUB_REPOSITORY"), "/")
	ref := ":ref:" + os.Getenv("GITHUB_REF")
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "jobs", "name": "Jobs", "audience": "https://jobs.test"}, nil)
	in := func(subject string) (int, string) {
		var c struct {
			ID string `json:"client_id"`
		}
		olga.do("acme", "POST", "/api/v1/applications/jobs/clients", m{"client_name": "Deploy", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.check"}, "token_endpoint_auth_method": "private_key_jwt",
			"workloads": []m{{"issuer": "https://token.actions.githubusercontent.com", "jwks_uri": "https://token.actions.githubusercontent.com/.well-known/jwks", "audience": issuer, "subject": subject}}}, &c)
		res, err := http.PostForm(issuer+"/oauth/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {c.ID}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {got.Value}})
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		var a struct{ Error string }
		json.Unmarshal(b, &a) // never the answer itself: it holds a token
		return res.StatusCode, a.Error
	}
	before, _ := in("repo:" + owner + "/" + repo + ref)
	after, why := in("repo:" + owner + "@" + os.Getenv("GITHUB_REPOSITORY_OWNER_ID") + "/" + repo + "@" + os.Getenv("GITHUB_REPOSITORY_ID") + ref)
	t.Logf("subject without IDs: %d, with IDs: %d", before, after)
	if (before == 200) == (after == 200) {
		t.Error("exactly one form of the subject has to be right", why)
	}
	if code, why := in("repo:" + owner + "/" + repo + ":ref:refs/heads/another"); code != 401 || why != "invalid_client" {
		t.Error("another branch got in", code, why)
	}
}
