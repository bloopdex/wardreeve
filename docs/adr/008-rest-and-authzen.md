# ADR-008: REST with OpenAPI for management, AuthZEN for decisions

- Status: **Accepted.**
- Date: 2026-12-29

**Problem.** Which protocols do applications and administrators use?

**Context.** OpenID AuthZEN Authorization API 1.0 has been final since January 2026 and defines JSON over HTTPS. It has no three-way result, consistency token or explanation format.

**Options.** REST/OpenAPI; gRPC; Connect (both from one schema); GraphQL; an own decision format only.

**Proposed direction.** REST and JSON under `/api/v1` with OpenAPI. Decisions through AuthZEN, plus a native endpoint for what AuthZEN lacks. No gRPC in 1.0.

**Why.** Any language can call it without an SDK, and clients can be generated. AuthZEN lets a customer leave or arrive without rewriting checks.

**Assessment.** Security: one style to secure; page cursors authenticated. Performance: encoding is small beside the network trip; batch requests cover pages with many checks. Operations: works through ordinary proxies. Compatibility: standard format; the obligations profile is still a draft and stays behind a version flag. Cost: one description file, checked in the build.

**Trade-offs.** No streaming.

**Consequences.** Unknown always maps to `decision: false` with a reason.

**Revisit when** a user measures the protocol as the bottleneck.

**As built (2026-12-29).** The OpenAPI description is made from the table of routes, so it cannot differ. AuthZEN passes the certification scenario of the OpenID suite. The client libraries are written by hand, not generated: they share one set of about 70 test cases, and generated ones would not refuse on error by themselves.
