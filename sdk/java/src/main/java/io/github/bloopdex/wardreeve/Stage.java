package io.github.bloopdex.wardreeve;

import java.util.List;

/**
 * Where a sign-in on the application's own pages stands, for its page to show.
 *
 * @param attempt to be kept for this browser; null when it is over
 * @param step identify, second, confirm_email, password, enroll, blocked, done or linked
 * @param methods what answer takes now: password, passkey, email, provider, totp, sms, recovery, new_password, enroll_passkey, enroll_totp
 * @param kind login, invite or recover
 * @param username once it is known who it is; else empty
 * @param signUp people can register themselves
 * @param recoveryCodes of a new second factor: show them once
 * @param person when it is done; else null
 */
public record Stage(Attempt attempt, String step, List<String> methods, String kind, String username, String name, List<Provider> providers, boolean signUp, int minPassword, List<String> recoveryCodes, Identity person) {
	/** An account elsewhere that people can sign in with. The provider says whose sign it is, for an icon: google, github, microsoft, okta, oidc for any other … */
	public record Provider(String id, String slug, String name, String provider) {
		static List<Provider> list(Object v) { return Json.list(v).stream().map(p -> new Provider(Json.text(p, "id"), Json.text(p, "slug"), Json.text(p, "name"), Json.text(p, "provider"))).toList(); }
	}

	@Override public String toString() { return "Stage[" + step + "]"; } // recovery codes do not belong in a log
}
