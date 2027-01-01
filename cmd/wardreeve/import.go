package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
)

// importUsers brings accounts from a file, some at a time. It goes on after an account that is refused, and
// says at the end which ones were: they can be put right and sent again, since those that exist are refused.
func (r remote) importUsers(ctx context.Context, name string, dry bool) error {
	in := io.Reader(os.Stdin)
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	raw, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	people, err := readUsers(raw)
	if err != nil {
		return err
	}
	const some = 100
	created, failed := 0, 0
	for at := 0; at < len(people); at += some {
		part := people[at:min(at+some, len(people))]
		out, err := r.call(ctx, http.MethodPost, "users/import", obj{"users": part, "dry_run": dry})
		if err != nil {
			return fmt.Errorf("after %d of %d accounts: %w", at, len(people), err)
		}
		items, _ := out["items"].([]any)
		for i, x := range items {
			if m, _ := x.(obj); m["error"] != nil {
				failed++
				fmt.Fprintf(os.Stderr, "%d: %s: %s\n", at+i+1, field(m, "username"), field(m, "error"))
			} else {
				created++
			}
		}
	}
	verb := "created"
	if dry {
		verb = "could be created"
	}
	fmt.Printf("%d %s, %d refused.\n", created, verb, failed)
	if failed > 0 {
		return errors.New("some accounts were refused")
	}
	return nil
}

// readUsers takes a JSON array, JSON objects one after another, or CSV with a line of names.
func readUsers(raw []byte) (out []obj, err error) {
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")))
	if len(raw) == 0 {
		return nil, errors.New("the file is empty")
	}
	if raw[0] == '[' || raw[0] == '{' {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if raw[0] == '[' {
			err = d.Decode(&out)
			return out, err
		}
		for {
			var u obj
			if err := d.Decode(&u); err == io.EOF {
				return out, nil
			} else if err != nil {
				return nil, fmt.Errorf("account %d: %w", len(out)+1, err)
			}
			out = append(out, u)
		}
	}
	c := csv.NewReader(bytes.NewReader(raw))
	first, _, _ := bytes.Cut(raw, []byte("\n"))
	if bytes.Count(first, []byte(";")) > bytes.Count(first, []byte(",")) { // as spreadsheets write it in many countries
		c.Comma = ';'
	}
	rows, err := c.ReadAll()
	if err != nil {
		return nil, err
	}
	head := rows[0]
	if !slices.Contains(head, "username") {
		return nil, errors.New("the first line of the file must name the columns, and one of them username")
	}
	for n, row := range rows[1:] {
		u := obj{}
		for i, v := range row {
			key := strings.TrimSpace(head[i])
			switch attribute, ok := strings.CutPrefix(key, "attributes."); {
			case v == "":
			case ok:
				a, _ := u["attributes"].(obj)
				if a == nil {
					a = obj{}
					u["attributes"] = a
				}
				a[attribute] = v
			case key == "email_verified" || key == "phone_verified" || key == "must_change":
				b, err := strconv.ParseBool(strings.ToLower(v))
				if err != nil {
					return nil, fmt.Errorf("line %d: %s is true or false", n+2, key)
				}
				u[key] = b
			default:
				u[key] = v
			}
		}
		out = append(out, u)
	}
	return out, nil
}
