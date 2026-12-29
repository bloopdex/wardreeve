// Command quickstart gives a person a document and asks whether they may read it.
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/bloopdex/wardreeve/client"
)

func main() {
	ctx := context.Background()
	wardreeve, err := client.New(os.Getenv("WARDREEVE_ISSUER"), client.Options{
		ClientID:     os.Getenv("WARDREEVE_CLIENT_ID"),
		ClientSecret: os.Getenv("WARDREEVE_CLIENT_SECRET"),
	})
	if err != nil {
		log.Fatal(err)
	}
	person := os.Getenv("WARDREEVE_PERSON") // the ID of a user, as in "sub"

	_, err = wardreeve.Write(ctx, "docs", []client.Tuple{{
		Object:   client.Ref{Type: "docs.document", ID: "1"},
		Relation: "owner",
		Subject:  client.Subject{Type: "user", ID: person},
	}}, nil)
	if err != nil {
		log.Fatal(err)
	}

	decision, err := wardreeve.Check(ctx, client.Question{
		Principal: person, // or Token: the access token that came with a request
		Action:    "read",
		Resource:  client.Resource{Type: "docs.document", ID: "1"},
	})
	if err != nil { // an error is never a permit
		log.Fatal(err)
	}
	fmt.Println("allowed:", decision.Allowed, decision.Reason)
}
