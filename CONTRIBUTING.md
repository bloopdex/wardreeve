# Contributing

Security defects go through [SECURITY.md](SECURITY.md), not here.

```sh
go build ./cmd/wardreeve          # Go 1.27
go test ./...                 # see docs/testing.md for the database and other tools
gofmt -l client cmd internal sdk/contract && go vet ./... && go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
```

- Read [architecture](docs/architecture.md), and the [decision records](docs/adr/INDEX.md) for what you want to change. A change to a decision starts with a new
  record.
- One language for everything first-party: Go. The client libraries are the exception.
- Few dependencies, no framework, no code generator. The smallest change that does all of the job.
- Every query names the tenant; every route has a permission; every one-time value is used up in one statement; every error refuses. The tests insist on it.
- Text for people is short, plain English, and says what to do next.
- After changing routes or settings: `UPDATE_GOLDEN=1 go test ./internal/api -run TestOpenAPIDocument` and
  `UPDATE_GOLDEN=1 go test ./cmd/wardreeve -run TestDocuments`, and read the difference.
- A change that people notice gets a line in the [changelog](CHANGELOG.md).
- Contributions are under the [licence](LICENSE) of the project (Apache-2.0).
