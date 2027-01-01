package io.github.bloopdex.wardreeve;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.jwk.source.RateLimitReachedException;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URLDecoder;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.ParseException;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Client for applications that use Wardreeve: it checks the access tokens that people bring, asks for
 * decisions, maintains relationships and signs people in.
 *
 * <pre>{@code
 * var wardreeve = new Wardreeve("https://id.example.com/t/acme", Wardreeve.Options.client(id, secret).withAudience("https://docs.example.com"));
 * var d = wardreeve.check(Question.byToken(token, "read", new Resource("docs.document", "1")));
 * if (!d.allowed()) ... // a WardreeveException is never a permit
 * }</pre>
 *
 * Safe for use by several threads. Make one and keep it.
 */
public final class Wardreeve {
	private static final long SKEW = 30; // seconds that clocks may differ
	private static final Base64.Encoder BASE64 = Base64.getUrlEncoder().withoutPadding();
	private static final SecureRandom RANDOM = new SecureRandom();

	/**
	 * Who the application is.
	 *
	 * @param apiToken agt_..., for scripts, instead of a client
	 * @param scopes for the client's own tokens
	 * @param audience what tokens for this application must name; needed by verify
	 * @param agent address of an agent beside the application, such as http://127.0.0.1:8181: check and checkAll ask it
	 * @param attempts for requests that are safe to repeat
	 * @param requestId see withRequestId
	 * @param observer see withObserver
	 */
	public record Options(String clientId, String clientSecret, String apiToken, String scopes, String audience, String agent, String agentToken, Duration timeout, int attempts, Supplier<String> requestId, Consumer<Exchange> observer) {
		private static final String DEFAULT_SCOPES = "authz.check authz.write";

		public static Options client(String id, String secret) { return new Options(id, secret, null, DEFAULT_SCOPES, null, null, "", Duration.ofSeconds(10), 3, null, null); }

		public static Options apiToken(String token) { return new Options("", null, token, DEFAULT_SCOPES, null, null, "", Duration.ofSeconds(10), 3, null, null); }

		public Options withScopes(String scopes) { return new Options(clientId, clientSecret, apiToken, scopes, audience, agent, agentToken, timeout, attempts, requestId, observer); }

		public Options withAudience(String audience) { return new Options(clientId, clientSecret, apiToken, scopes, audience, agent, agentToken, timeout, attempts, requestId, observer); }

		public Options withAgent(String agent, String token) { return new Options(clientId, clientSecret, apiToken, scopes, audience, agent, token, timeout, attempts, requestId, observer); }

		/** For requests that are safe to repeat; at least 1. */
		public Options withAttempts(int attempts) { return new Options(clientId, clientSecret, apiToken, scopes, audience, agent, agentToken, timeout, attempts, requestId, observer); }

		public Options withTimeout(Duration timeout) { return new Options(clientId, clientSecret, apiToken, scopes, audience, agent, agentToken, timeout, attempts, requestId, observer); }

		/** The ID of the request that the application is answering: it goes along, and into the server's log. For example MDC::get. */
		public Options withRequestId(Supplier<String> requestId) { return new Options(clientId, clientSecret, apiToken, scopes, audience, agent, agentToken, timeout, attempts, requestId, observer); }

		/** Hears of every request to the API, for logs, metrics and traces. */
		public Options withObserver(Consumer<Exchange> observer) { return new Options(clientId, clientSecret, apiToken, scopes, audience, agent, agentToken, timeout, attempts, requestId, observer); }

		@Override public String toString() { return "Options[" + clientId + "]"; } // secrets do not belong in a log
	}

	/**
	 * One request to the API and what came back. It holds no token and no body.
	 *
	 * @param attempt 1 for the first
	 * @param status 0 without an answer
	 * @param requestId under which the server's log and audit log have it
	 * @param error of the connection, or null
	 */
	public record Exchange(String method, String path, int attempt, int status, String requestId, Duration duration, Exception error) {}

	/** What the API answered. body is a JSON object, or null. */
	public record Answer(Map<String, Object> body, String revision) {}

	private final String issuer;
	private final Options o;
	private final String agent;
	private final HttpClient http;
	private final JWKSource<SecurityContext> keys;
	private String token = "";
	private long until; // System.nanoTime
	private WardreeveException inVain; // why the server last gave no token
	private long inVainAt;

	/** @param issuer the address of the tenant, as in its tokens */
	public Wardreeve(String issuer, Options options) {
		this.issuer = address(issuer);
		o = options;
		agent = options.agent == null ? null : address(options.agent);
		http = HttpClient.newBuilder().connectTimeout(options.timeout).followRedirects(HttpClient.Redirect.NEVER).build();
		int ms = Math.toIntExact(options.timeout.toMillis());
		try {
			// A withdrawn key stops working after ten minutes; invented key IDs cause one request in 30 seconds;
			// while the server is away, the known keys do for an hour.
			keys = JWKSourceBuilder.create(URI.create(this.issuer + "/oauth/jwks").toURL(), new DefaultResourceRetriever(ms, ms, 1 << 20) {
				@Override protected HttpURLConnection openHTTPConnection(URL url) throws IOException {
					var c = super.openHTTPConnection(url);
					c.setInstanceFollowRedirects(false);
					return c;
				}
			}).cache(600_000, ms * 2L).rateLimited(30_000).outageTolerant(3_600_000).build();
		} catch (MalformedURLException e) {
			throw new IllegalArgumentException(e);
		}
	}

	private static String address(String s) {
		var u = URI.create(s);
		if (u.getHost() == null || !"https".equals(u.getScheme()) && !("http".equals(u.getScheme()) && Set.of("localhost", "127.0.0.1", "[::1]").contains(u.getHost()))) throw new IllegalArgumentException("wardreeve: \"" + s + "\" is not an https address");
		return s.replaceAll("/+$", "");
	}

	// ---------------------------------------------------------------- decisions

	public Decision check(Question q) { return checkAll(List.of(q), null).get(0); }

	/**
	 * Up to 200 questions, answered from the same state.
	 *
	 * @param minRevision what a change returned, so that older data refuses; or null
	 */
	public List<Decision> checkAll(List<Question> qs, String minRevision) {
		var a = send(true, "POST", "/api/v1/check", Json.object("requests", qs.stream().map(Question::json).toList(), "min_revision", minRevision), agent == null ? null : new By(agent, o.agentToken, null));
		var ds = a.body == null ? List.<Map<String, Object>>of() : Json.list(a.body.get("decisions"));
		if (ds.size() != qs.size()) throw new WardreeveException("the server did not answer every question");
		return ds.stream().map(Decision::of).toList();
	}

	/** Which objects of a type may somebody act on? The ID in the resource is ignored. */
	public Objects listObjects(Question q) { return Objects.of(send(true, "POST", "/api/v1/list-objects", q.json(), null).body); }

	/** Adds and removes relationships in one step and returns the revision, for checkAll. Writing the same again changes nothing. */
	public String write(String app, List<Tuple> add, List<Tuple> remove) {
		return send(true, "POST", "/api/v1/applications/" + segment(app) + "/relations", Map.of("add", add.stream().map(Tuple::json).toList(), "remove", remove.stream().map(Tuple::json).toList()), null).revision;
	}

	/** Removes every relationship of a deleted object. The type is without the application's name. */
	public void forget(String app, String type, String id) { call("DELETE", "/api/v1/applications/" + segment(app) + "/objects/" + segment(type) + "/" + segment(id), null); }

	/**
	 * Says what objects of a type are called, by their IDs, so that whoever manages access finds and recognizes them: at
	 * most 1000 at a time. An empty name forgets it. The type is without the application's name.
	 */
	public void name(String app, String type, Map<String, String> names) {
		call("PUT", "/api/v1/applications/" + segment(app) + "/objects", Map.of("objects", names.entrySet().stream().map(e -> Map.of("type", type, "id", e.getKey(), "name", e.getValue())).toList()));
	}

	/**
	 * Any request of the API, described in its OpenAPI document. POST and PATCH are not repeated.
	 *
	 * @param body a JSON object, or null
	 */
	public Answer call(String method, String path, Map<String, Object> body) { return send(!method.equals("POST") && !method.equals("PATCH"), method, path, body, null); }

	/** The sign-in on the application's own pages, for one browser. */
	public SignIn signIn(Browser browser) { return new SignIn(this, browser); }

	/** The account of the person whose access token this is, for the application's own account pages. */
	public Account account(String token, Browser browser) {
		if (token == null || token.isEmpty()) throw new IllegalArgumentException("wardreeve: an account needs the person's access token");
		return new Account(this, token, browser);
	}

	Map<String, Object> as(String token, Browser browser, String method, String path, Map<String, Object> body) { return send(!method.equals("POST") && !method.equals("PATCH"), method, path, body, new By(issuer, token, browser)).body; }

	// ---------------------------------------------------------------- transport

	/** Whom to ask, with what token if not the client's own, and for which browser. */
	private record By(String base, String token, Browser browser) {}

	private static String encode(String s) { return URLEncoder.encode(s, StandardCharsets.UTF_8); }

	static String segment(String s) { return encode(s).replace("+", "%20"); }

	private static String form(Map<String, String> m) { return m.entrySet().stream().map(e -> encode(e.getKey()) + "=" + encode(e.getValue())).collect(Collectors.joining("&")); }

	private HttpResponse<String> fetch(HttpRequest.Builder r) throws IOException {
		var asked = http.sendAsync(r.timeout(o.timeout).build(), HttpResponse.BodyHandlers.ofString()); // the time of a request ends with the first line of its answer
		try {
			return asked.get(o.timeout.toMillis(), TimeUnit.MILLISECONDS);
		} catch (TimeoutException e) {
			asked.cancel(true);
			throw new HttpTimeoutException("no whole answer in " + o.timeout.toMillis() + " ms");
		} catch (ExecutionException e) {
			throw e.getCause() instanceof IOException i ? i : new IOException(e.getCause());
		} catch (InterruptedException e) {
			asked.cancel(true);
			Thread.currentThread().interrupt();
			throw new WardreeveException("interrupted", e);
		}
	}

	private static void pause(double ms) {
		try {
			Thread.sleep((long) ms);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new WardreeveException("interrupted", e);
		}
	}

	private void observe(Exchange e) {
		if (o.observer != null) o.observer.accept(e);
	}

	/** Steps in a path that lead to another address: what belongs there is an ID, and no ID looks like them. */
	private static final Pattern DOTS = Pattern.compile("(^|/)(\\.|%2e){1,2}([/?#]|$)", Pattern.CASE_INSENSITIVE);

	private Answer send(boolean again, String method, String path, Map<String, Object> body, By by) {
		if (DOTS.matcher(path).find()) throw new IllegalArgumentException("wardreeve: \"" + path.substring(path.lastIndexOf('/') + 1) + "\" is not an ID");
		boolean renewed = false;
		for (int n = 1;; n++) {
			var token = by == null || by.token == null ? access() : by.token;
			WardreeveException failure;
			var wait = "";
			long start = System.nanoTime();
			try {
				var r = HttpRequest.newBuilder(URI.create((by == null ? issuer : by.base) + path)).header("Authorization", "Bearer " + token);
				if (body != null) r.header("Content-Type", "application/json");
				if (by != null && by.browser != null) {
					if (by.token != null && by.browser.ip() != null) r.header("X-Browser-IP", by.browser.ip());
					if (by.token != null && by.browser.userAgent() != null) r.header("X-Browser-Agent", by.browser.userAgent());
					if (by.browser.languages() != null) r.header("Accept-Language", by.browser.languages());
				}
				var caller = o.requestId == null ? null : o.requestId.get();
				if (caller != null && !caller.isEmpty()) r.header("X-Request-Id", caller);
				var a = fetch(r.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(JSONObjectUtils.toJSONString(body))));
				int status = a.statusCode();
				var answered = a.headers().firstValue("X-Request-Id").orElse("");
				observe(new Exchange(method, path, n, status, answered, Duration.ofNanos(System.nanoTime() - start), null));
				var json = Json.parse(a.body());
				if (status < 300) {
					if (json == null && !a.body().isBlank()) throw new WardreeveException("the answer is not a JSON object");
					return new Answer(json, a.headers().firstValue("X-Authz-Revision").orElse(""));
				}
				failure = new WardreeveException(status, json == null ? Map.of() : json, answered);
				wait = a.headers().firstValue("Retry-After").orElse("");
				if (status == 401 && !renewed && (by == null || by.token == null) && o.apiToken == null) { // revoked or expired early: one more try
					renewed = true;
					synchronized (this) {
						if (this.token.equals(token)) this.token = "";
					}
					continue;
				}
				if (!passing(status)) throw failure;
			} catch (IOException e) {
				failure = new WardreeveException("the server cannot be reached", e);
				observe(new Exchange(method, path, n, 0, "", Duration.ofNanos(System.nanoTime() - start), e));
			}
			if (!again || n >= o.attempts) throw failure;
			pause(wait.matches("[0-2]?\\d|30") ? 1000 * Integer.parseInt(wait) : after(n));
		}
	}

	/** Whether another try may change the answer. */
	private static boolean passing(int status) { return status == 429 || status == 502 || status == 503 || status == 504; }

	/** Milliseconds to wait after the nth try. */
	private static double after(int n) { return 100 * (1 << n) * ThreadLocalRandom.current().nextDouble(0.5, 1); }

	private String access() {
		if (o.apiToken != null) return o.apiToken;
		long began = System.nanoTime();
		synchronized (this) {
			if (inVain != null && inVainAt - began > 0) throw inVain; // asked and failed while this thread waited: the same again would take as long
			for (int n = 1; token.isEmpty() || System.nanoTime() - until >= 0; n++) {
				try {
					var t = grant(Map.of("grant_type", "client_credentials", "scope", o.scopes, "resource", issuer + "/api"));
					long life = ((Number) t.get("expires_in")).longValue();
					token = (String) t.get("access_token");
					until = System.nanoTime() + Duration.ofSeconds(life - Math.min(life / 5, 30)).toNanos();
				} catch (WardreeveException e) {
					if (e.getCause() instanceof InterruptedException) throw e; // which concerns this thread alone
					boolean passing = e instanceof WardreeveException.OAuth x ? "temporarily_unavailable".equals(x.error()) : e.getCause() instanceof IOException || passing(e.status());
					if (!passing || n >= o.attempts) {
						inVain = e;
						inVainAt = System.nanoTime();
						throw e;
					}
					pause(after(n));
				}
			}
			return token;
		}
	}

	/** Asks the token endpoint, for example with grant_type refresh_token, and returns its answer. */
	public Map<String, Object> grant(Map<String, String> form) {
		var r = HttpRequest.newBuilder(URI.create(issuer + "/oauth/token")).header("Content-Type", "application/x-www-form-urlencoded");
		var f = new LinkedHashMap<>(form);
		if (o.clientSecret == null) f.put("client_id", o.clientId);
		else r.header("Authorization", "Basic " + Base64.getEncoder().encodeToString((encode(o.clientId) + ":" + encode(o.clientSecret)).getBytes(StandardCharsets.UTF_8))); // RFC 6749 §2.3.1
		try {
			var a = fetch(r.POST(HttpRequest.BodyPublishers.ofString(form(f))));
			var body = Json.parse(a.body());
			if (a.statusCode() == 200 && body != null && body.get("access_token") instanceof String) return body;
			if (body != null && body.get("error") instanceof String e) throw new WardreeveException.OAuth(e, Json.text(body, "error_description"));
			throw new WardreeveException(a.statusCode(), Map.of("detail", "the token endpoint gave no token"), a.headers().firstValue("X-Request-Id").orElse(""));
		} catch (IOException e) {
			throw new WardreeveException("the server cannot be reached", e);
		}
	}

	// ---------------------------------------------------------------- tokens

	private JWTClaimsSet open(String token, String typ, String audience) {
		try {
			var claims = new DefaultJWTClaimsVerifier<SecurityContext>(audience, new JWTClaimsSet.Builder().issuer(issuer).build(), Set.of("exp", "iat"));
			claims.setMaxClockSkew((int) SKEW);
			var p = new DefaultJWTProcessor<SecurityContext>();
			p.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(new JOSEObjectType(typ), new JOSEObjectType("application/" + typ)));
			p.setJWSKeySelector(new JWSVerificationKeySelector<>(Set.of(JWSAlgorithm.ES256, JWSAlgorithm.RS256), keys));
			p.setJWTClaimsSetVerifier(claims);
			var jwt = SignedJWT.parse(token);
			var c = p.process(jwt, null);
			if (jwt.getHeader().getKeyID() == null || c.getAudience().size() != 1 || c.getIssueTime().getTime() / 1000 > System.currentTimeMillis() / 1000 + SKEW) throw new WardreeveException.Token();
			return c;
		} catch (RateLimitReachedException e) {
			try {
				keys.get(new JWKSelector(new JWKMatcher.Builder().build()), null);
			} catch (KeySourceException none) { // not an unknown key: there are none at all, and the server was just asked in vain
				throw new WardreeveException("the signing keys cannot be fetched", none);
			}
			throw new WardreeveException.Token();
		} catch (ParseException | BadJOSEException e) {
			throw new WardreeveException.Token();
		} catch (KeySourceException e) {
			throw new WardreeveException("the signing keys cannot be fetched", e);
		} catch (JOSEException e) {
			throw new WardreeveException.Token();
		}
	}

	/**
	 * Checks an access token (RFC 9068) without asking the server, and returns its claims; sub is the only
	 * stable name. It stays good until it expires, five minutes by default, even if the session has ended
	 * since; check knows at once. Tokens bound to a key or certificate are refused, because this method
	 * cannot see the proof.
	 *
	 * @throws WardreeveException.Token if the token is not good; other exceptions if that cannot be found out
	 */
	public Map<String, Object> verify(String token) {
		if (o.audience == null) throw new IllegalStateException("wardreeve: an audience is needed to verify tokens");
		var c = open(token, "at+jwt", o.audience);
		if (c.getSubject() == null || c.getSubject().isEmpty() || c.getClaim("cnf") != null) throw new WardreeveException.Token();
		return c.getClaims();
	}

	/** Whom a back-channel logout is about. Without a session (null), end all of the subject's. */
	public record SignedOut(String session, String subject) {}

	/** Reads the message of a back-channel logout (the form field logout_token). */
	public SignedOut signedOut(String token) {
		var c = open(token, "logout+jwt", o.clientId);
		if (!(c.getClaim("events") instanceof Map<?, ?> events) || !events.containsKey("http://schemas.openid.net/event/backchannel-logout") || c.getClaim("nonce") != null || c.getClaim("sid") == null && c.getSubject() == null) throw new WardreeveException.Token();
		return new SignedOut((String) c.getClaim("sid"), c.getSubject());
	}

	// ---------------------------------------------------------------- sign-in

	static String random() {
		var b = new byte[32];
		RANDOM.nextBytes(b);
		return BASE64.encodeToString(b);
	}

	static String challenge(String verifier) {
		try {
			return BASE64.encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

	/** Returns the address to send the browser to, and what to keep until it comes back. */
	public Login.Start begin(Login.Options p) {
		long now = System.currentTimeMillis() / 1000;
		var l = new Login(random(), random(), random(), p.redirect(), p.strong(), p.fresh() ? now : p.maxAge() > 0 ? now - p.maxAge() : 0);
		var q = new LinkedHashMap<>(Map.of("response_type", "code", "client_id", o.clientId, "redirect_uri", p.redirect(), "scope", p.scope() == null ? "openid profile email" : p.scope(), "state", l.state(), "nonce", l.nonce(), "code_challenge_method", "S256"));
		q.put("code_challenge", challenge(l.verifier()));
		if (p.strong()) q.put("acr_values", "aal2");
		if (p.fresh()) q.put("prompt", "login");
		else if (p.maxAge() > 0) q.put("max_age", Long.toString(p.maxAge()));
		if (p.silent()) q.put("prompt", "none");
		else if (p.create()) q.put("prompt", "create");
		if (p.hint() != null) q.put("login_hint", p.hint());
		if (p.language() != null) q.put("ui_locales", p.language());
		return new Login.Start(issuer + "/oauth/authorize?" + form(q), l);
	}

	/** Takes the raw query that the browser brought back and returns the person. An exception means that nobody is signed in. */
	public Identity finish(Login l, String query) {
		var q = new LinkedHashMap<String, String>();
		for (var pair : (query == null ? "" : query).split("&")) {
			int i = pair.indexOf('=');
			if (i > 0) q.put(URLDecoder.decode(pair.substring(0, i), StandardCharsets.UTF_8), URLDecoder.decode(pair.substring(i + 1), StandardCharsets.UTF_8));
		}
		if (l.state() == null || l.state().isEmpty() || !MessageDigest.isEqual(l.state().getBytes(StandardCharsets.UTF_8), q.getOrDefault("state", "").getBytes(StandardCharsets.UTF_8))) throw new WardreeveException("the answer does not belong to this sign-in");
		if (!issuer.equals(q.get("iss"))) throw new WardreeveException("the answer comes from another server");
		if (q.containsKey("error")) throw new WardreeveException.OAuth(q.get("error"), q.getOrDefault("error_description", ""));
		return person(grant(Map.of("grant_type", "authorization_code", "code", q.getOrDefault("code", ""), "redirect_uri", l.redirect(), "code_verifier", l.verifier())), l.nonce(), l.strong(), l.after());
	}

	/** Checks the ID token of a sign-in and reads who it is. */
	Identity person(Map<String, Object> t, String nonce, boolean strong, long after) {
		var c = open(Json.text(t, "id_token"), "JWT", o.clientId);
		if (nonce == null || nonce.isEmpty() || !nonce.equals(c.getClaim("nonce"))) throw new WardreeveException("the ID token belongs to another sign-in");
		if (strong && !"aal2".equals(c.getClaim("acr"))) throw new WardreeveException("the person did not use two factors");
		if (after > 0 && !(c.getClaim("auth_time") instanceof Number at && at.longValue() >= after - SKEW)) throw new WardreeveException("the person did not sign in again");
		Map<String, Object> info;
		try {
			var a = fetch(HttpRequest.newBuilder(URI.create(issuer + "/oauth/userinfo")).header("Authorization", "Bearer " + t.get("access_token")));
			info = a.statusCode() == 200 ? Json.parse(a.body()) : null;
		} catch (IOException e) {
			throw new WardreeveException("the server cannot be reached", e);
		}
		if (info == null || c.getSubject() == null || !c.getSubject().equals(info.get("sub"))) throw new WardreeveException("the user information cannot be had"); // OpenID Connect Core §5.3.2
		var all = new LinkedHashMap<>(c.getClaims());
		all.putAll(info);
		return new Identity(c.getSubject(), Json.text(all, "sid"), Json.text(all, "preferred_username"), Json.text(all, "name"), Json.text(all, "email"), Boolean.TRUE.equals(all.get("email_verified")), Json.strings(all.get("groups")), Json.strings(all.get("roles")), all, t);
	}

	/** The address that ends the person's session and then leads back. */
	public String signOutUrl(String back) { return issuer + "/oauth/logout?" + form(Map.of("client_id", o.clientId, "post_logout_redirect_uri", back)); }

	/** The same with the ID token of the sign-in: Wardreeve does not ask again whether the person wants that. */
	public String signOutUrl(String back, String idToken) { return signOutUrl(back) + "&" + form(Map.of("id_token_hint", idToken)); }

	/** Wardreeve's own page where people manage passkeys, password, second factors and sessions, for applications without one; see account. It leads back to the home page that is registered for the client (client_uri). */
	public String accountUrl() { return issuer + "/account/?" + form(Map.of("from", o.clientId)); }

	/** What an API says about itself: the JSON to serve, to everybody, at the address. */
	public record Description(String address, String json) {}

	/**
	 * What an API says about itself, so that programs which know only its address, such as assistants that use an MCP server, find the way to sign in (RFC 9728).
	 * The audience must be the https address of the API, exactly as its users write it. scopes are what they may ask for.
	 */
	public Description describe(String... scopes) {
		var u = URI.create(o.audience == null ? "" : o.audience);
		if (!Set.of("http", "https").contains(String.valueOf(u.getScheme())) || u.getRawAuthority() == null || u.getFragment() != null) throw new IllegalStateException("wardreeve: the audience \"" + o.audience + "\" is not the address of an API");
		var said = new java.util.LinkedHashMap<String, Object>(Map.of("resource", o.audience, "authorization_servers", List.of(issuer), "bearer_methods_supported", List.of("header")));
		if (scopes.length > 0) said.put("scopes_supported", List.of(scopes));
		return new Description(u.getScheme() + "://" + u.getRawAuthority() + "/.well-known/oauth-protected-resource" + u.getRawPath().replaceAll("/$", "") + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery()), JSONObjectUtils.toJSONString(said));
	}
}
