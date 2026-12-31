package io.github.bloopdex.wardreeve;

import java.util.List;
import java.util.Map;

/**
 * Somebody's own account, for the application's own pages about it. Reading needs the scope account of the person's
 * token, changing how they sign in account.manage and a sign-in within the last hour, with their second factor if they
 * have one; see confirm. Answers are as the OpenAPI document describes them.
 */
public final class Account {
	private final Wardreeve w;
	private final String token;
	private final Browser browser;

	Account(Wardreeve w, String token, Browser browser) {
		this.w = w;
		this.token = token;
		this.browser = browser;
	}

	/** What the person must do before a change. */
	public enum Confirm { NOTHING, SIGN_IN, TWO_FACTORS }

	/** Whether the error of a change means that the person must first confirm that it is them: signIn(browser).begin with their access token, and then the change again. */
	public static Confirm confirm(Exception e) {
		if (!(e instanceof WardreeveException w) || !w.code().equals("step_up_required")) return Confirm.NOTHING;
		return w.required().stream().anyMatch(o -> o.kind().equals("require_aal")) ? Confirm.TWO_FACTORS : Confirm.SIGN_IN;
	}

	/** Any other request of the API as this person. body is a JSON object, or null. */
	public Map<String, Object> call(String method, String path, Map<String, Object> body) { return w.as(token, browser, method, path, body); }

	private Map<String, Object> me(String method, String path, Map<String, Object> body) { return call(method, "/api/v1/me" + path, body); }

	private static List<String> codes(Map<String, Object> m) { return m == null ? List.of() : Json.strings(m.get("recovery_codes")); }

	/** user, factors, min_password and session. */
	public Map<String, Object> get() { return me("GET", "", null); }

	public void rename(String name) { me("PATCH", "", Map.of("name", name)); }

	/** Sends a link to a new address, which counts once the link was opened. Until then the old one stays. */
	public void setEmail(String email) { me("PUT", "/email", Map.of("email", email)); }

	/** Sends that link again. */
	public void verifyEmail() { me("POST", "/email/verify", Map.of()); }

	/** Ends all other sessions. */
	public void setPassword(String password) { me("PUT", "/password", Map.of("password", password)); }

	/** A passkey must remain. */
	public void removePassword() { me("DELETE", "/password", null); }

	/** Returns options, for the browser, and ceremony, for addPasskey. */
	public Map<String, Object> beginPasskey() { return me("POST", "/passkeys/options", Map.of()); }

	/** The first second factor brings recovery codes, to be shown once. */
	public List<String> addPasskey(String ceremony, String name, Map<String, Object> response) { return codes(me("POST", "/passkeys", Map.of("ceremony", ceremony, "name", name, "response", response))); }

	public void removePasskey(String id) { me("DELETE", "/passkeys/" + Wardreeve.segment(id), null); }

	/** The key for an authenticator app: key, uri, and qr, an image. */
	public Map<String, Object> beginTotp() { return me("POST", "/totp", Map.of()); }

	/** Takes the app's first code. The first second factor brings recovery codes, to be shown once. */
	public List<String> addTotp(String name, String code) { return codes(me("POST", "/totp/confirm", Map.of("name", name, "code", code))); }

	public void removeTotp(String id) { me("DELETE", "/totp/" + Wardreeve.segment(id), null); }

	public List<String> newRecoveryCodes() { return codes(me("POST", "/recovery-codes", Map.of())); }

	public List<Map<String, Object>> sessions() { return Json.list(me("GET", "/sessions", null).get("items")); }

	public void endSession(String id) { me("DELETE", "/sessions/" + Wardreeve.segment(id), null); }

	/** Ends every session and token but this one. */
	public void endOtherSessions() { me("DELETE", "/sessions", null); }

	/** Accounts elsewhere that sign this person in. */
	public List<Map<String, Object>> linked() { return Json.list(me("GET", "/identities", null).get("items")); }

	/** Providers that can be connected. */
	public List<Stage.Provider> providers() { return Stage.Provider.list(me("GET", "/connections", null).get("items")); }

	/** What to keep for this browser, and where to send it. */
	public record Link(Attempt attempt, String location) {}

	/** Begins connecting an account elsewhere. Give what comes back to SignIn.answer with Answer.provider. */
	public Link link(String provider, String returnTo) {
		var r = me("POST", "/identities", Map.of("provider", provider, "return_to", returnTo, "browser", browser.json()));
		return new Link(new Attempt(Json.text(r, "flow"), "", "", false), Json.text(r, "location"));
	}

	/** @param connection the connection_id of what linked returned */
	public void unlink(String connection) { me("DELETE", "/identities/" + Wardreeve.segment(connection), null); }
}
