package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DeviceCode is a sign-in that a person completes in a browser (RFC 8628). Show them the address
// and the code.
type DeviceCode struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// String leaves out the code of the device, which does not belong in a log.
func (d DeviceCode) String() string { return "DeviceCode[" + d.UserCode + "]" }

// Device starts a sign-in for a program without a browser.
func (c *Client) Device(ctx context.Context, scope string) (d DeviceCode, err error) {
	raw, err := c.form(ctx, "/oauth/device", url.Values{"scope": {scope}})
	if err == nil {
		err = json.Unmarshal(raw, &d)
	}
	return d, err
}

// WaitForDevice asks until the person has answered or the code expires.
func (c *Client) WaitForDevice(ctx context.Context, d DeviceCode) (Tokens, error) {
	pause := time.Duration(max(d.Interval, 5)) * time.Second
	for {
		select {
		case <-ctx.Done():
			return Tokens{}, ctx.Err()
		case <-time.After(pause):
		}
		t, err := c.Grant(ctx, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {d.DeviceCode}})
		var e *OAuthError
		switch {
		case errors.As(err, &e) && e.Code == "authorization_pending":
		case errors.As(err, &e) && e.Code == "slow_down":
			pause += 5 * time.Second
		default:
			return t, err
		}
	}
}

// Revoke ends a refresh or access token and everything that came from the same sign-in.
func (c *Client) Revoke(ctx context.Context, token string) error {
	_, err := c.form(ctx, "/oauth/revoke", url.Values{"token": {token}})
	return err
}

// Grant asks the token endpoint. It is never repeated, because codes and refresh tokens work once.
func (c *Client) Grant(ctx context.Context, form url.Values) (t Tokens, err error) {
	raw, err := c.form(ctx, "/oauth/token", form)
	if err == nil {
		err = json.Unmarshal(raw, &t)
	}
	return t, err
}

// form sends a form with the client's own authentication.
func (c *Client) form(ctx context.Context, path string, form url.Values) ([]byte, error) {
	if c.o.ClientSecret == "" {
		form.Set("client_id", c.o.ClientID)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.issuer+path, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.o.ClientSecret != "" {
		r.SetBasicAuth(url.QueryEscape(c.o.ClientID), url.QueryEscape(c.o.ClientSecret))
	}
	status, _, raw, err := c.roundTrip(r)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		e := &OAuthError{Code: "http", Detail: http.StatusText(status)}
		json.Unmarshal(raw, e)
		e.Status = status
		return nil, e
	}
	return raw, nil
}
