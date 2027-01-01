package audit

import (
	"strings"
	"time"
)

// Kind describes one type of event, for people who choose what a webhook tells and who read the log.
type Kind struct {
	Type      string         `json:"type"`
	Name      string         `json:"name" say:"yes"`
	Category  string         `json:"category" say:"yes"`
	When      string         `json:"when" say:"yes"`
	Sensitive bool           `json:"sensitive"` // worth looking at: a refusal, or a change to who can do what
	Example   map[string]any `json:"example"`   // what a webhook gets
}

type entry struct {
	typ, name, when string
	sensitive       bool
	target          string
	data            map[string]any
}

type m = map[string]any

const some = ":0198c0de-0000-7000-8000-000000000001" // the ID in examples

// The whole list of what is recorded. TestCatalog compares it with the code that records.
var catalog = []struct {
	category string
	entries  []entry
}{
	{"Sign-in and sessions", []entry{
		{"login.succeeded", "A person signed in", "A person finished signing in and got a session.", false, "session", m{"amr": []string{"pwd", "otp", "mfa"}, "aal": 2, "risk": 0}},
		{"login.failed", "A sign-in failed", "A wrong password, code or passkey, a blocked account, or too many attempts.", true, "user", m{"why": "password"}},
		{"login.renewed", "A person confirmed their identity", "A person who was signed in proved it again, such as before a sensitive change.", false, "session", m{"amr": []string{"hwk", "mfa"}, "aal": 2}},
		{"login.recovery_requested", "A recovery link was requested", "Somebody asked for a link to regain an account that exists.", true, "user", nil},
		{"tenant.signed_out", "Everybody was signed out", "All sessions and tokens ended at once, except those of whoever did it. With api_tokens the API tokens too.", true, "tenant", m{"sessions": 1204, "api_tokens": false}},
		{"session.ended", "A session ended", "Signed out, ended by somebody, or over by its time.", false, "user", m{"session": "0198c0de-0000-7000-8000-000000000002", "why": "signed_out"}},
	}},
	{"Sign-in methods", []entry{
		{"credential.password_set", "A password was set", "A person chose a password, or an administrator set a temporary one.", true, "user", m{"temporary": false}},
		{"credential.password_removed", "A password was removed", "A person does without a password from now on.", true, "user", nil},
		{"credential.passkey_added", "A passkey was added", "A person made a passkey.", true, "user", m{"synced": true}},
		{"credential.passkey_removed", "A passkey was removed", "A person or an administrator removed a passkey.", true, "user", nil},
		{"credential.passkey_clone_warning", "A passkey may have been copied", "A passkey's counter went backwards. The sign-in was refused.", true, "user", nil},
		{"credential.totp_added", "An authenticator app was added", "A person confirmed an authenticator app.", true, "user", nil},
		{"credential.totp_removed", "An authenticator app was removed", "A person removed an authenticator app.", true, "user", nil},
		{"credential.recovery_codes_made", "Recovery codes were created", "The earlier codes stopped working.", true, "user", nil},
		{"credential.factors_reset", "Passkeys and second factors were reset", "An administrator removed all of a person's passkeys, apps and codes.", true, "user", nil},
	}},
	{"People", []entry{
		{"user.created", "An account was created", "By an administrator, by registration, by your directory, or at a first sign-in through a provider.", false, "user", m{"kind": "human", "status": "active"}},
		{"user.imported", "Accounts were imported", "An administrator brought accounts from another system. Each one also has its own event.", true, "tenant", m{"created": 200, "failed": 0}},
		{"user.updated", "An account was changed", "Its profile, attributes or status. The names of the changed fields are given, not their values.", false, "user", m{"fields": []string{"name"}, "status": "active"}},
		{"user.deleted", "An account was deleted", "Its access and personal data were erased.", true, "user", nil},
		{"user.unused", "An unused account will be suspended", "Its owner was told by email, if there is an address. Signing in once keeps the account.", false, "user", m{"until": "2027-01-08T12:00:00Z"}},
		{"user.suspended_by_rule", "An account was suspended by itself", "Its end has passed, or nobody used it for as long as the settings allow.", true, "user", m{"why": "ended"}},
		{"user.data_exported", "A person downloaded their data", "From their own account page.", false, "user", nil},
		{"user.email_verified", "An email address was verified", "Somebody opened the link that was sent to it.", false, "user", nil},
		{"user.invite_link", "An invitation was created", "A link with which a new person chooses how to sign in.", false, "user", nil},
		{"user.recover_link", "A recovery link was created", "An administrator made a link to regain an account.", true, "user", nil},
	}},
	{"Groups", []entry{
		{"group.created", "A group was created", "By an administrator or your directory.", false, "group", m{"kind": "team", "name": "Design"}},
		{"group.updated", "A group was changed", "Its name, kind, description or attributes.", false, "group", m{"kind": "team", "name": "Design"}},
		{"group.deleted", "A group was deleted", "Its members lost what they had through it.", false, "group", m{"name": "Design"}},
	}},
	{"Roles and access", []entry{
		{"role.saved", "A role was created or changed", "Everybody who holds it has the new permissions at once.", true, "role", m{"permissions": []string{"tenant:users.read"}, "includes": []string{}}},
		{"role.deleted", "A role was deleted", "Only a role that nobody holds can be.", false, "role", nil},
		{"role.assigned", "A role was assigned", "To a person or to the members of a group.", true, "user", m{"role": "auditor", "scope": "tenant" + some}},
		{"role.unassigned", "A role was removed from someone", "From a person or from the members of a group.", true, "user", m{"role": "auditor", "scope": "tenant" + some}},
		{"relationships.changed", "Relationships changed", "Memberships, owners, shares, parents or blocks were written or removed.", false, "tenant", m{"added": []string{"docs.document:1#viewer@user" + some}, "removed": []string{}}},
		{"delegation.created", "Somebody lets another act for them", "A person gave a part of their access to somebody else or to a program.", true, "delegation", m{"object": "docs.document:1", "actions": []string{"read"}}},
		{"delegation.revoked", "A delegation ended", "By whoever gave it, or by an administrator.", false, "delegation", nil},
		{"sod_rule.created", "A separation-of-duties rule was created", "It limits which roles one person may hold together.", false, "sod_rule", m{"name": "Payments", "roles": []string{"payer", "approver"}, "max_held": 1}},
		{"sod_rule.deleted", "A separation-of-duties rule was removed", "The roles may be held together again.", true, "sod_rule", nil},
		{"decision.allowed", "A decision was allowed that a policy wants recorded", "Only for policies with the obligation to record it.", false, "docs.document", m{"action": "read"}},
	}},
	{"Requests and reviews", []entry{
		{"access.requested", "Access was requested", "A request, or emergency access that was taken at once.", false, "request", m{"kind": "role", "role": "auditor", "scope": "tenant" + some, "minutes": 60, "reason": "Quarterly audit"}},
		{"access.decided", "A request was decided", "Somebody approved or refused it. More approvals may be needed.", false, "request", m{"approve": true, "comment": ""}},
		{"access.granted", "Requested access began", "All approvals were there, or it was an emergency.", true, "request", m{"kind": "role", "user": some[1:], "until": "2027-01-01T12:00:00Z"}},
		{"access.used", "An approval was used", "The application carried out what was approved, and the approval counts no more.", false, "request", nil},
		{"access.ended", "Requested access ended early", "It was withdrawn or ended before its time.", false, "request", nil},
		{"access.reviewed", "Emergency access was reviewed", "Somebody closed the look back at it.", false, "request", m{"comment": "As agreed"}},
		{"review.started", "An access review began", "It lists existing access for somebody to confirm.", false, "review", m{"name": "First quarter", "items": 42}},
		{"review.decided", "An entry of an access review was decided", "Somebody said whether this access stays. What does not is removed when the review closes.", false, "review", m{"access": "tenant:0198c0de-0000-7000-8000-000000000001#role.auditor@user:0198c0de-0000-7000-8000-000000000002", "keep": true}},
		{"review.closed", "An access review ended", "What was withdrawn in it is removed.", false, "review", m{"removed": 3, "undecided": 0}},
	}},
	{"Applications and policies", []entry{
		{"application.created", "An application was created", "", false, "application", m{"slug": "docs", "audience": "https://docs.example.com"}},
		{"application.updated", "An application was changed", "Its name, audience or settings.", false, "application", m{"slug": "docs", "audience": "https://docs.example.com"}},
		{"application.deleted", "An application was deleted", "With its clients, policies and relationships.", true, "application", m{"slug": "docs", "relationships": 12}},
		{"policy.submitted", "A policy version waits for approval", "A draft was submitted for review.", false, "application", m{"version": 3}},
		{"policy.approved", "A policy version was approved", "Somebody else than its authors approved it.", false, "application", m{"version": 3}},
		{"policy.discarded", "A policy version was discarded", "A draft, or a version in review.", false, "application", m{"version": 3, "state": "draft"}},
		{"policy.published", "A policy version was published", "It decides from now on.", true, "application", m{"version": 3, "previous": 2}},
		{"policy.activated", "A policy version was activated", "A version that was published before decides again.", true, "application", m{"version": 3, "previous": 2}},
		{"policy.rolled_back", "Policies were rolled back", "An earlier version decides again.", true, "application", m{"version": 2, "previous": 3}},
	}},
	{"Clients and tokens", []entry{
		{"client.created", "A client was created", "A program that can ask for tokens.", true, "client", m{"name": "Docs web", "enabled": true}},
		{"client.updated", "A client was changed", "Its name, addresses, grants or scopes, or whether it is enabled.", true, "client", m{"name": "Docs web", "enabled": true}},
		{"client.deleted", "A client was deleted", "Its tokens stopped working.", false, "client", nil},
		{"client.secret_rotated", "A client secret was created", "The earlier one works for the given minutes, or not at all.", true, "client", m{"overlap_minutes": 60}},
		{"client.authentication_failed", "A client could not prove who it is", "A wrong secret, key or certificate.", true, "client", m{"why": "secret"}},
		{"client.authorized", "A client got access for a person", "A person signed in to it, and it got its first tokens.", false, "client", m{"scopes": []string{"openid", "profile"}, "audience": "https://docs.example.com"}},
		{"client.access_refused", "A person may not use an application", "It lets in only people who hold a role there.", true, "client", m{"why": "not_assigned"}},
		{"consent.given", "Somebody agreed to an application", "A person allowed a client what it asked for.", false, "client", m{"scopes": []string{"openid", "email"}}},
		{"consent.withdrawn", "Somebody took back an agreement", "The client's tokens for this person stopped working.", false, "client", nil},
		{"grant.revoked", "Tokens were revoked", "Because of a sign-out, a change, or because a token was used twice and may be stolen.", true, "grant", m{"why": "reuse"}},
		{"token.created", "An API token was created", "A person or an administrator made a long-lived token.", true, "user", m{"name": "Backup", "scopes": []string{"admin"}}},
		{"token.used_elsewhere", "An API token was refused in a foreign network", "It is right, but was used outside of the networks it is limited to. Somebody may have stolen it. Recorded once an hour for each token.", true, "user", m{"token": "0198c0de-0000-7000-8000-000000000002"}},
		{"token.expiring", "An API token is about to expire", "Once, two weeks before, if it was made for longer than four weeks.", true, "user", m{"token": "0198c0de-0000-7000-8000-000000000001", "name": "Backup", "until": "2027-06-30"}},
		{"token.revoked", "An API token was revoked", "", false, "user", nil},
		{"token.exchanged", "A token was exchanged", "A service got a token to act for a person at another one.", false, "user", m{"audience": "https://docs.example.com", "scopes": []string{"read"}}},
	}},
	{"Identity providers", []entry{
		{"connection.created", "An identity provider was added", "", true, "connection", m{"kind": "oidc", "slug": "google", "enabled": true, "issuer": "https://accounts.google.com", "secret_changed": true}},
		{"connection.updated", "An identity provider was changed", "Its settings or secret. The secret itself is never told.", true, "connection", m{"kind": "oidc", "slug": "google", "enabled": true, "issuer": "https://accounts.google.com", "secret_changed": false}},
		{"connection.secret_expiring", "The secret of an identity provider is about to expire", "Each week in the month before the day that was entered for it. Afterwards nobody can sign in through the provider.", true, "connection", m{"until": "2027-06-30"}},
		{"connection.deleted", "An identity provider was removed", "Accounts stay, but nobody signs in through it any more.", true, "connection", nil},
		{"connection.signed_out", "Everybody who came through an identity provider was signed out", "Their sessions and the tokens from them ended at once, except those of whoever did it.", true, "connection", m{"sessions": 318}},
		{"identity.linked", "An external account was linked", "To an account here, by the person or at a first sign-in.", true, "user", m{"how": "person"}},
		{"identity.unlinked", "An external account was unlinked", "", true, "user", nil},
		{"identity.failed", "A provider's answer was refused", "The provider could not be reached, or its answer was not valid.", true, "connection", m{"step": "token", "why": "the provider refused the client"}},
		{"identity.groups_refused", "Groups from a provider were rejected", "Taking them over would have broken a rule.", true, "user", m{"why": "separation of duties"}},
	}},
	{"Organization and records", []entry{
		{"tenant.created", "The organization was created", "", false, "tenant", nil},
		{"tenant.updated", "Settings were changed", "With the settings before and after.", true, "tenant", m{"before": m{}, "after": m{}}},
		{"tenant.active", "The organization was activated", "By the operator of the platform.", false, "tenant", nil},
		{"tenant.suspended", "The organization was suspended", "By the operator of the platform. Nobody can sign in.", true, "tenant", nil},
		{"tenant.limits", "Limits were changed", "How much the organization may use, by the operator of the platform.", false, "tenant", m{"before": m{}, "after": m{"users": 1000}}},
		{"tenant.deletion_scheduled", "The organization will be deleted", "By the operator of the platform. It is suspended, and everything is erased at the given time.", true, "tenant", m{"at": "2027-01-31T12:00:00Z"}},
		{"tenant.kept", "The deletion was cancelled", "The organization stays, and is suspended until somebody resumes it.", true, "tenant", nil},
		{"tenant.deleted", "An organization was deleted", "Recorded in the system tenant, with the end of the audit chain that went with it.", true, "tenant", m{"slug": "acme", "asked_by": "user" + some, "users": 40, "events": 1200, "last_seal": 12, "last_hash": "5f2c"}},
		{"tenant.exported", "All data was exported", "A file with all data except secrets.", true, "tenant", nil},
		{"tenant.imported", "The organization was imported", "From such a file.", true, "tenant", m{"rows": 1200}},
		{"tenant.restored", "A backup was restored", "Changes since the backup are undone.", true, "tenant", nil},
		{"tenant.restore_checked", "A restored backup was processed", "Somebody confirmed that access is in order again.", false, "tenant", nil},
		{"mail_text.changed", "The text of a mail was changed", "", true, "tenant", m{"name": "invite"}},
		{"mail_text.removed", "The usual text of a mail is back", "", false, "tenant", m{"name": "invite"}},
		{"domain.added", "A host name was added", "", false, "tenant", m{"host": "login.example.com"}},
		{"domain.verified", "A host name was verified", "", false, "tenant", m{"host": "login.example.com"}},
		{"domain.removed", "A host name was removed", "Passkeys that were made there stopped working.", true, "tenant", m{"host": "login.example.com"}},
		{"key.rotated", "Signing keys were rotated", "The next key signs; the earlier one still verifies.", false, "key", m{"alg": "ES256"}},
		{"key.revoked", "A signing key was revoked", "Tokens that were signed with it stopped working.", true, "key", nil},
		{"audit.exported", "The audit log was exported", "", true, "tenant", m{"type": "login."}},
		{"audit.shortened", "Old events left the audit log", "The setting for how long it is kept removed them. The seal says where it was cut, so that the rest can still be verified.", true, "tenant", m{"events": 1200, "seal": 12, "hash": "5f2c"}},
		{"webhook.created", "A webhook was added", "", true, "webhook", m{"url": "https://hooks.example.com/wardreeve", "events": []string{"user.created"}}},
		{"webhook.failing", "A webhook does not take its messages", "Nothing has reached it for about two days. The administrators were told by email, at most once a week.", true, "webhook", m{"error": "https://hooks.example.com/wardreeve answered with status 500"}},
		{"webhook.disabled", "A webhook was switched off", "Its receiver answered 410, which means that it is gone.", true, "webhook", nil},
		{"webhook.updated", "A webhook was changed", "Its address, events or state.", true, "webhook", m{"url": "https://hooks.example.com/wardreeve", "events": []string{"user.created"}, "enabled": true}},
		{"webhook.secret_rotated", "A webhook got a new secret", "Messages are signed with the new one from now on.", true, "webhook", nil},
		{"webhook.deleted", "A webhook was removed", "", true, "webhook", nil},
	}},
}

var titles = map[string]string{}

func init() {
	for _, c := range catalog {
		for _, e := range c.entries {
			titles[e.typ] = e.name
		}
	}
}

// Catalog lists every type of event there is, in groups.
func Catalog() []Kind {
	var out []Kind
	at := time.Date(2027, 1, 1, 11, 0, 0, 0, time.UTC)
	for _, c := range catalog {
		for _, e := range c.entries {
			out = append(out, Kind{e.typ, e.name, c.category, strings.TrimSpace(e.when), e.sensitive, Message(e.typ, e.target+some, e.data, at)})
		}
	}
	return out
}

// Message is what a webhook would get for an event that did not happen.
func Message(typ, target string, data map[string]any, at time.Time) map[string]any {
	if data == nil {
		data = m{}
	}
	return m{"id": "0198c0de-0000-7000-8000-000000000003", "type": typ, "actor": "user:0198c0de-0000-7000-8000-000000000004", "target": target, "outcome": "ok", "data": data, "at": at.Format(time.RFC3339)}
}
