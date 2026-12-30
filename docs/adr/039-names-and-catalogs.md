# ADR-039: People see names, and the server says what there is to choose from

- Status: **Accepted.**
- Date: 2026-12-30

**Context.** The console showed IDs, and asked for them: a relationship was `docs.document:7#viewer@user:0198…`, a webhook got `role.` typed, a provider was a JSON text. The names existed only as Go
constants, or nowhere. Objects of applications had no name in Wardreeve at all.

**Requirements.** Nobody has to read or type an internal ID to administer Wardreeve. Developers can still get at IDs. The console holds no list of its own that could disagree with the server. Names must not
become a way to see what somebody may not see.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Lists in the console's code | Quick | Wrong with the next event or permission |
| Names in every list of the API | One request | Changes every answer; names of the same person sent hundreds of times |
| One request that names what a page shows | No list changes; can be kept in the page | One more request |
| Ask the application for the names of its objects | Always right | Wardreeve would have to call every application, and wait for it |
| The application tells the names | Simple; like relationships | A name can be old |

**Evaluation criteria.** Whether two lists can disagree; what is sent and to whom; what it costs an application.

**Evidence.** `TestCatalog` compares the events with the code that records them, `TestPermissionCatalog` the permissions with those the engine knows; `TestNames` who gets which name;
`TestConsole` fails if an ID is visible on any page, and `TestConsoleWizards` walks the new ways to choose.

**Decision.**

- Three catalogs: `GET /events`, `/permissions/catalog`, `/connections/catalog`. Each entry says in words what it is, and events come with an example. The provider catalog has the fields of the form and what
  to do at the provider, so a new provider needs no change in the console. Its status says how far it was tried, and nothing more.
- `POST /names` turns up to a page of references into names. It gives a name only to those who may see the thing. A missing one is told apart from one that may not be seen only if the caller may see the
  kind.
- Applications say what their objects are called: `PUT /applications/{app}/objects`, `name` in the libraries. It is optional. Without a name the console shows the kind and the application's own key, as "Document 7",
  or "a document without a name" if the key is a UUID.
- One field to choose with everywhere: it searches on the server, works with the keyboard, and takes several where that makes sense.
- **Technical view**: under *Developers*, whoever wants to see IDs switches them on, until the page is loaded again. The same page says what an ID from a log belongs to.
- `POST /simulate` takes roles, attributes, other callers and unpublished versions, and is answered by the engine itself. The browser never works out an answer.

**Consequences.** What the application calls its objects is stored at Wardreeve: that can be personal data, and counts towards the limits of the tenant. The documentation says so. The export has it.

**Compatibility.** Only additions, and one table (migration 5). The formats of events, permissions and relationships are as they were; event names are only described, not renamed.

**Security.** `/names` answers for what the caller may see. An address of a provider that changes needs its secret again, so that a form that is easy to use is not an easy way to send the secret elsewhere.

**Reconsider when** applications want names in several languages, or the catalog of providers changes more often than Wardreeve.
