# Quality of the tests

What there is and how to run it: [testing](../testing.md). Here: do the tests notice mistakes, and do they fail for no reason?

## What is good

- They run against a real PostgreSQL, a real browser, real LDAP, and in the pipeline real Keycloak, Patroni, Kubernetes and the suite of the OpenID Foundation. Nothing of Wardreeve itself is imitated.
- What matters most is asked of two programs, and the answers are compared (decisions, lists, agents, lives of sessions and approvals).
- The pipeline says with `WARDREEVE_TEST_REQUIRE_…` what must be there, so that a missing browser is a failure and not a skipped test.

## What was wrong with them

| # | Finding | What it hid | Now |
|---|---|---|---|
| TQ-1 | The kit that ends the connection before the *n*th query left one out in each run | That a token was called invalid when the database failed at just that one (DB-16) | It counts again each time, and says when nothing was cut |
| TQ-2 | A test looked at the answer of a change, not at what was kept | A language that SCIM confirmed and dropped (CL-1) | It reads again |
| TQ-3 | Eight tests slept for 0.3 to 0.5 seconds so that something else waits for a lock by then | On a slow day nothing waited, and the test passed without trying | `testkit.Waiting` asks PostgreSQL who waits |
| TQ-4 | The size of the pool went by the processors of the machine | With four or fewer, three requests could not wait at the same time | Eight everywhere |
| TQ-5 | `TestLargeTenant` ran in no workflow | A page that is slow with 100,000 people | In the complete run of the pipeline |
| TQ-6 | A test read the answer of a command together with lines that an old server wrote into the same pipe | Nothing; it failed by chance | It reads the answer only |
| TQ-7 | Mistakes of the console were in what a person does in an order that no test had | UX-1, UX-3 to UX-6 | `TestConsoleKeeps` |

## Each test was seen to fail

For the corrections of this branch, the test was run against the code as it was, or the defect was put back afterwards, and it failed. The exceptions, where a look at the code had to do:

| Correction | Why there is no test |
|---|---|
| The last second of a check over the API and a seal (DB-13) | The moment cannot be met on purpose without a hook in the product |
| A wrong turn of a virtual thread, other small things in the libraries | They would test the language |
| Texts, labels, a plural | The texts are their own proof; every one is in all languages (`TestConsoleLanguages`, the check of `internal/i18n`) |

## Coverage

It is in the [assessment](FINAL-ENGINEERING-QUALITY-ASSESSMENT.md#measured). It is high, and it did not show TQ-1 to TQ-3: every line of them was covered. It is used to find what nobody tries, and it is no goal.

## Left as it is

- The whole takes ten minutes or more on one machine ([D8](../project/technical-debt.md)).
- No tool changes the code at random to see which tests notice. By hand it was done for each correction; for all code it would take days of computing.
- Nobody tested with a real telephone, a hardware key, or an account at a commercial provider. Stand-ins are marked as such in [conformance](../security/conformance.md).
