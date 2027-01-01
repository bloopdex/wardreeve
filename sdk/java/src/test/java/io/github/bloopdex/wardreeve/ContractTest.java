package io.github.bloopdex.wardreeve;

import static org.junit.jupiter.api.Assertions.*;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/** The cases that every client library must pass. Run: go run ./sdk/contract sdk/java mvn test */
class ContractTest {
	static final Map<String, Object> CASES = Json.parse(get(System.getenv("WARDREEVE_CONTRACT") + "/cases"));

	static String get(String url) {
		try {
			return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(url)).build(), HttpResponse.BodyHandlers.ofString()).body();
		} catch (Exception e) {
			throw new IllegalStateException("WARDREEVE_CONTRACT is not set right; see this class", e);
		}
	}

	static Stream<DynamicTest> each(String kind, Consumer<Map<String, Object>> test) {
		return Json.list(CASES.get(kind)).stream().map(x -> DynamicTest.dynamicTest(kind + ": " + x.get("name"), () -> test.accept(x)));
	}

	static Wardreeve connect(Map<String, Object> x) { return connect(x, e -> {}); }

	static Wardreeve connect(Map<String, Object> x, Consumer<Wardreeve.Exchange> observer) {
		var o = Wardreeve.Options.client((String) CASES.get("client_id"), (String) CASES.get("client_secret")).withAudience((String) CASES.get("audience")).withRequestId(() -> "caller-1").withObserver(observer);
		var agent = Json.text(x, "agent");
		return new Wardreeve((String) x.get("issuer"), agent.isEmpty() ? o : o.withAgent(agent, "agent-token"));
	}

	static boolean ok(Map<String, Object> x) { return (Boolean) x.get("ok"); }

	@TestFactory Stream<DynamicTest> verify() {
		return each("verify", x -> {
			if (ok(x)) {
				assertEquals(x.get("subject"), connect(x).verify((String) x.get("token")).get("sub"));
				return;
			}
			var e = assertThrows(WardreeveException.class, () -> connect(x).verify((String) x.get("token")));
			assertEquals(!(Boolean) x.get("unavailable"), e instanceof WardreeveException.Token, e.toString());
		});
	}

	@TestFactory Stream<DynamicTest> signedOut() {
		return each("signed_out", x -> {
			if (!ok(x)) {
				assertThrows(WardreeveException.Token.class, () -> connect(x).signedOut((String) x.get("token")));
				return;
			}
			var s = connect(x).signedOut((String) x.get("token"));
			assertEquals(x.get("subject"), s.subject());
			assertEquals(x.get("session"), s.session() == null ? "" : s.session());
		});
	}

	@TestFactory Stream<DynamicTest> finish() {
		return each("finish", x -> {
			@SuppressWarnings("unchecked") var l = (Map<String, Object>) x.get("login");
			var login = new Login((String) l.get("state"), (String) l.get("nonce"), (String) l.get("verifier"), (String) l.get("redirect"), (Boolean) l.get("strong"), ((Number) l.get("after")).longValue());
			if (ok(x)) {
				var who = connect(x).finish(login, (String) x.get("query"));
				assertEquals(List.of("ulf", "Ulf Ü", List.of("staff")), List.of(who.username(), who.name(), who.groups()));
				return;
			}
			var e = assertThrows(WardreeveException.class, () -> connect(x).finish(login, (String) x.get("query")));
			assertEquals(x.get("code"), e instanceof WardreeveException.OAuth a ? a.error() : "");
		});
	}

	@TestFactory Stream<DynamicTest> own() {
		return each("own", x -> {
			var c = connect(x);
			var browser = new Browser("198.51.100.7", "Test Browser", null, "ja");
			var at = c.signIn(browser).begin(new SignIn.Wanted("openid", (Boolean) x.get("strong"), null, null, null));
			assertEquals(List.of("identify", List.of("password", "provider"), "okta"), List.of(at.step(), at.methods(), at.providers().get(0).provider()));
			assertNull(at.person());
			var answer = Answer.password("ulf", (String) x.get("password"));
			if (ok(x)) {
				var done = c.signIn(browser).answer(at.attempt(), answer);
				assertEquals(List.of("done", "Ulf Ü"), List.of(done.step(), done.person().name()));
				assertNull(done.attempt());
				assertEquals("ulf", ((Map<?, ?>) c.account((String) done.person().tokens().get("access_token"), browser).get().get("user")).get("username"));
				return;
			}
			assertEquals(x.get("code"), assertThrows(WardreeveException.class, () -> c.signIn(browser).answer(at.attempt(), answer)).code());
		});
	}

	@TestFactory Stream<DynamicTest> webhooks() {
		return each("webhooks", x -> {
			@SuppressWarnings("unchecked") var headers = (Map<String, String>) x.get("headers");
			var secret = (String) x.get("secret");
			var body = ((String) x.get("body")).getBytes(java.nio.charset.StandardCharsets.UTF_8);
			if (ok(x)) {
				var e = Webhook.read(secret, headers::get, body);
				assertEquals(List.of("e1", "user.created", Map.of("name", "Ulf Ü 日本")), List.of(e.get("id"), e.get("type"), e.get("data")));
			} else {
				Class<? extends RuntimeException> kind = secret.equals("whsec_") ? IllegalArgumentException.class : WardreeveException.Webhook.class;
				assertThrows(kind, () -> Webhook.read(secret, headers::get, body));
			}
		});
	}

	@SuppressWarnings("unchecked")
	@TestFactory Stream<DynamicTest> visible() {
		return each("visible", x -> {
			var d = Decision.of((Map<String, Object>) x.get("decision"));
			var record = (Map<String, Object>) x.get("record");
			if (ok(x)) assertEquals(x.get("want"), d.visible(record));
			else assertThrows(IllegalStateException.class, () -> d.visible(record));
		});
	}

	@SuppressWarnings("unchecked")
	@TestFactory Stream<DynamicTest> lists() {
		return each("lists", x -> {
			var object = Ref.list(List.of(x.get("object"))).get(0);
			assertEquals(x.get("want"), Objects.of((Map<String, Object>) x.get("list")).allows(object, Ref.list(x.get("inside")).toArray(Ref[]::new)).name().toLowerCase(java.util.Locale.ROOT));
		});
	}

	@Test void confirm() {
		assertEquals(Account.Confirm.NOTHING, Account.confirm(new IllegalStateException()));
		for (var x : Map.of("require_aal", Account.Confirm.TWO_FACTORS, "reauthenticate", Account.Confirm.SIGN_IN).entrySet())
			assertEquals(x.getValue(), Account.confirm(new WardreeveException(403, Map.of("code", "step_up_required", "required", List.of(Map.of("kind", x.getKey(), "args", List.of("2")))), "")));
	}

	@TestFactory Stream<DynamicTest> calls() {
		return each("calls", x -> {
			var heard = new ArrayList<Wardreeve.Exchange>();
			var q = Question.by("p", "read", new Resource("docs.document", "1"));
			Runnable run = switch ((String) x.get("do")) {
				case "check" -> () -> assertTrue(connect(x, heard::add).checkAll(List.of(q, q), null).stream().allMatch(Decision::allowed));
				case "post" -> () -> connect(x, heard::add).call("POST", "/api/v1/things", Map.of());
				case "name" -> () -> connect(x, heard::add).name("docs", "document", Map.of("1", "Budget"));
				default -> () -> connect(x, heard::add).call("DELETE", "/api/v1/things/1", null);
			};
			if (ok(x)) run.run();
			else {
				var e = assertThrows(WardreeveException.class, run::run);
				assertEquals(((Number) x.get("status")).intValue(), e.status());
				if (!"".equals(x.get("code"))) assertEquals(x.get("code"), e.code());
				if (e.status() != 0) assertEquals(heard.get(heard.size() - 1).requestId(), e.requestId());
			}
			assertEquals(String.valueOf(((Number) x.get("requests")).intValue()), get(x.get("issuer") + "/count"));
			assertEquals(((Number) x.get("events")).intValue(), heard.size());
		});
	}

	/** A server that says nothing, or stops in the middle, keeps nobody waiting longer than one question takes. */
	@Test void silentServer() throws Exception {
		var asked = new java.util.concurrent.atomic.AtomicInteger();
		var stop = new java.util.concurrent.CountDownLatch(1);
		var server = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
		var threads = java.util.concurrent.Executors.newCachedThreadPool();
		server.setExecutor(threads);
		server.createContext("/", x -> {
			asked.incrementAndGet();
			x.sendResponseHeaders(200, 100);
			x.getResponseBody().write('{');
			x.getResponseBody().flush();
			try {
				stop.await();
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
			}
			x.close();
		});
		server.start();
		try {
			var c = new Wardreeve("http://127.0.0.1:" + server.getAddress().getPort(), Wardreeve.Options.client("c", "s").withTimeout(java.time.Duration.ofMillis(500)).withAttempts(1));
			long began = System.nanoTime();
			var all = new ArrayList<java.util.concurrent.Future<WardreeveException>>();
			for (int n = 0; n < 5; n++) all.add(threads.submit(() -> assertThrows(WardreeveException.class, () -> c.call("GET", "/api/v1/me", null))));
			for (var f : all) assertEquals(0, f.get(10, java.util.concurrent.TimeUnit.SECONDS).status());
			assertTrue(System.nanoTime() - began < 1_500_000_000L);
			assertEquals(1, asked.get());
		} finally {
			stop.countDown();
			server.stop(0);
			threads.shutdownNow();
		}
	}

	@Test void addresses() {
		var o = Wardreeve.Options.client("c", "s");
		for (var bad : List.of("", "id.example.com", "http://id.example.com/t/a", "ftp://localhost")) assertThrows(IllegalArgumentException.class, () -> new Wardreeve(bad, o), bad);
		assertThrows(IllegalArgumentException.class, () -> new Wardreeve("https://id.example.com/t/a", o.withAgent("http://agent:8181", "")));
		var w = new Wardreeve("https://id.example.com/t/a", o);
		for (var id : List.of(".", "..")) assertThrows(IllegalArgumentException.class, () -> w.account("t", new Browser(null, null, null)).endSession(id)); // would be the address above: your sessions, or you
		assertThrows(IllegalArgumentException.class, () -> w.account("", new Browser(null, null, null)));
		assertFalse(new Login("hush", "hush", "hush", "r", false, 0).toString().contains("hush"));
	}

	@Test void begin() {
		var s = connect(Map.of("issuer", "https://id.example.com/t/a")).begin(new Login.Options("https://app.test/callback", null, true, false, 0, false, null));
		assertTrue(s.url().startsWith("https://id.example.com/t/a/oauth/authorize?"));
		for (var part : List.of("state=" + s.login().state(), "nonce=" + s.login().nonce(), "code_challenge_method=S256", "acr_values=aal2", "redirect_uri=https%3A%2F%2Fapp.test%2Fcallback")) assertTrue(s.url().contains(part), part);
		assertFalse(s.url().contains(s.login().verifier()));
		var c = connect(Map.of("issuer", "https://id.example.com/t/a"));
		assertTrue(c.begin(new Login.Options("https://app.test/callback", null, false, false, 0, false, null, true)).url().contains("prompt=create"));
		assertTrue(c.begin(new Login.Options("https://app.test/callback").withLanguage("fr")).url().contains("ui_locales=fr"));
		assertTrue(c.signOutUrl("https://app.test/", "x.y").endsWith("&id_token_hint=x.y"));
		assertTrue(c.accountUrl().matches("https://id\\.example\\.com/t/a/account/\\?from=.+"));
	}

	@Test void describe() {
		var options = Wardreeve.Options.client("x", null);
		var d = new Wardreeve("https://id.example.com/t/a", options.withAudience("https://tools.example.com/mcp")).describe("tools.use");
		assertEquals("https://tools.example.com/.well-known/oauth-protected-resource/mcp", d.address());
		for (var part : List.of("\"resource\":\"https:\\/\\/tools.example.com\\/mcp\"", "\"scopes_supported\":[\"tools.use\"]")) assertTrue(d.json().replace("\\/", "/").contains(part.replace("\\/", "/")), d.json());
		assertThrows(IllegalStateException.class, () -> new Wardreeve("https://id.example.com/t/a", options.withAudience("app:docs")).describe());
	}
}
