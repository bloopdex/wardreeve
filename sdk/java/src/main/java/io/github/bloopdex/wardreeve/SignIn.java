package io.github.bloopdex.wardreeve;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Signs people in, registers them and gets them back in on the application's own pages. All of this happens on
 * the application's server; the browser sees only what the application shows. The client needs the scope login,
 * in its registration and in Options.withScopes.
 *
 * <pre>{@code
 * var at = wardreeve.signIn(browser).begin(SignIn.Wanted.scope("openid profile email account account.manage"));
 * // keep at.attempt() for this browser, show at.methods(), and with what the person gave:
 * at = wardreeve.signIn(browser).answer(at.attempt(), Answer.password(login, password));
 * if (at.person() != null) ... // signed in; otherwise show at.step(), such as "second"
 * }</pre>
 *
 * A WardreeveException has the code "wrong" if the answer was, "too_many_attempts" after too many, and "login_expired" if
 * the person has to begin again.
 */
public final class SignIn {
	private final Wardreeve w;
	private final Browser browser;

	SignIn(Wardreeve w, Browser browser) {
		this.w = w;
		this.browser = browser;
	}

	/**
	 * What a sign-in is for.
	 *
	 * @param strong with two factors
	 * @param resource the API that the access token is for, if not the application's own; or null
	 * @param hint for begin: a username or email address, or null
	 * @param accessToken for begin: of somebody who is signed in. They confirm that it is them, and their session goes on; or null
	 */
	public record Wanted(String scope, boolean strong, String resource, String hint, String accessToken) {
		public static Wanted scope(String scope) { return new Wanted(scope, false, null, null, null); }

		@Override public String toString() { return "Wanted[" + scope + "]"; }
	}

	/** What became of a link: its purpose, what happened, and how it goes on (or null). */
	public record Opened(String purpose, String done, Stage stage) {}

	private Map<String, Object> post(String path, Map<String, Object> body) {
		var b = new LinkedHashMap<>(body);
		b.put("browser", browser.json());
		return w.as(null, browser, "POST", "/api/v1/login" + path, b);
	}

	private static Map<String, Object> body(Wanted p, Attempt at) {
		return Json.object("scope", p.scope, "nonce", at.nonce(), "code_challenge", Wardreeve.challenge(at.verifier()), "acr_values", p.strong ? "aal2" : null, "resource", p.resource);
	}

	private Stage stage(Attempt at, Map<String, Object> s) {
		var step = Json.text(s, "step");
		var flow = Json.text(s, "flow");
		Identity person = null;
		if (step.equals("done")) {
			person = w.person(w.grant(Map.of("grant_type", "authorization_code", "code", Json.text(s, "code"), "code_verifier", at.verifier())), at.nonce(), at.strong(), 0);
			at = null;
		} else if (step.equals("linked")) at = null;
		else if (!flow.isEmpty()) at = new Attempt(flow, at.nonce(), at.verifier(), at.strong());
		@SuppressWarnings("unchecked") var user = s.get("user") instanceof Map<?, ?> u ? (Map<String, Object>) u : Map.<String, Object>of();
		return new Stage(at, step, Json.strings(s.get("methods")), Json.text(s, "kind"), Json.text(user, "username"), Json.text(user, "name"), Stage.Provider.list(s.get("providers")), Boolean.TRUE.equals(s.get("sign_up")), s.get("min_password") instanceof Number n ? n.intValue() : 0, Json.strings(s.get("recovery_codes")), person);
	}

	private static Attempt attempt(Wanted p) { return new Attempt("", Wardreeve.random(), Wardreeve.random(), p.strong); }

	public Stage begin(Wanted p) {
		var at = attempt(p);
		var body = body(p, at);
		if (p.hint != null) body.put("login_hint", p.hint);
		if (p.accessToken != null) body.put("access_token", p.accessToken);
		return stage(at, post("", body));
	}

	/** Where it stands, for a page that was loaded again. */
	public Stage step(Attempt at) { return stage(at, post("/step", Map.of("flow", at.flow()))); }

	/**
	 * What a method needs first: options for a passkey (passkey, enroll_passkey), key, uri and qr for an authenticator
	 * app (enroll_totp), or a code that goes out (email, sms).
	 *
	 * @param login for email, of somebody not yet known; or null
	 */
	public Map<String, Object> prepare(Attempt at, String method, String login) { return post("/prepare", Json.object("flow", at.flow(), "method", method, "login", login)); }

	/**
	 * The address of a provider to send the browser to, or empty if none speaks for the domain of login.
	 *
	 * @param slug of the provider, or null to find it by login
	 * @param returnTo a redirect address of the client
	 */
	public String provider(Attempt at, String slug, String login, String returnTo) { return Json.text(post("/prepare", Json.object("flow", at.flow(), "method", "provider", "provider", slug, "login", login, "return_to", returnTo)), "location"); }

	/** Answers the step. */
	public Stage answer(Attempt at, Answer a) {
		var body = new LinkedHashMap<>(a.json);
		body.put("flow", at.flow());
		return stage(at, post("/answer", body));
	}

	/** Registers somebody. A link to finish it goes to their address; the answer is the same if they already have an account. */
	public void register(String username, String email, String name, String password) { post("/register", Json.object("username", username, "email", email, "name", name, "password", password)); }

	/** Sends a recovery link, if there is such an account. The answer does not say. */
	public void recover(String login) { post("/recover", Map.of("login", login)); }

	/** What a link from a mail is for: invite, recover, signup or verify. Ask this when the page opens, and open the link after a click: mail scanners visit links too. */
	public String look(String token) { return Json.text(post("/link", Map.of("token", token)), "purpose"); }

	/** Opens a link from a mail, once. */
	public Opened open(String token, Wanted p) {
		var at = attempt(p);
		var body = body(p, at);
		body.put("token", token);
		body.put("open", true);
		var r = post("/link", body);
		@SuppressWarnings("unchecked") var login = (Map<String, Object>) r.get("login");
		return new Opened(Json.text(r, "purpose"), Json.text(r, "done"), login == null ? null : stage(at, login));
	}

	/** Signs out: ends the session (Identity.session), here and in other applications. */
	public void end(String session) { post("/end", Map.of("session", session)); }
}
