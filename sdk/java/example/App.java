import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.github.bloopdex.wardreeve.Wardreeve;
import io.github.bloopdex.wardreeve.WardreeveException;
import io.github.bloopdex.wardreeve.Identity;
import io.github.bloopdex.wardreeve.Login;
import io.github.bloopdex.wardreeve.Objects;
import io.github.bloopdex.wardreeve.Question;
import io.github.bloopdex.wardreeve.Ref;
import io.github.bloopdex.wardreeve.Resource;
import io.github.bloopdex.wardreeve.Tuple;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.stream.Collectors;

/**
 * A small application: people sign in with Wardreeve, and Wardreeve decides who may see which document. Its
 * settings come from the environment; see ../../README.md. Run after mvn package, with Java 17 or newer:
 * java -cp "target/classes:target/lib/*" example/App.java
 */
public class App {
	record Session(Login login, Identity who) {}

	/** Ends a request with a status and a text. */
	static class Answer extends RuntimeException {
		private static final long serialVersionUID = 1;
		final int status;
		final String text;

		Answer(int status, String text) { this.status = status; this.text = text; }
	}

	interface Handler { void handle(HttpExchange x) throws IOException; }

	static final String ADDRESS = System.getenv("APP_ADDRESS"); // http://localhost:8081
	static final Wardreeve WARDREEVE = new Wardreeve(System.getenv("WARDREEVE_ISSUER"), Wardreeve.Options.client(System.getenv("WARDREEVE_CLIENT_ID"), System.getenv("WARDREEVE_CLIENT_SECRET")).withAudience(System.getenv("WARDREEVE_AUDIENCE")));

	// Sessions and documents live in memory here; keep them in your database.
	static final Map<String, Session> SESSIONS = new ConcurrentHashMap<>();
	static final Map<String, String> DOCUMENTS = new ConcurrentHashMap<>();

	public static void main(String[] args) throws IOException {
		var server = HttpServer.create(new InetSocketAddress("localhost", URI.create(ADDRESS).getPort()), 0);
		server.setExecutor(Executors.newCachedThreadPool());
		server.createContext("/", x -> {
			try {
				route(x);
			} catch (Answer a) {
				send(x, a.status, a.text);
			} catch (RuntimeException e) {
				e.printStackTrace();
				send(x, 503, "This does not work right now.");
			} finally {
				x.close();
			}
		});
		server.start();
	}

	static void route(HttpExchange x) throws IOException {
		var path = x.getRequestURI().getPath();
		switch (x.getRequestMethod() + " " + path) {
			case "GET /" -> send(x, 200, "Hello " + (session(x).who == null ? "stranger" : session(x).who.username()));
			case "GET /login" -> {
				var s = WARDREEVE.begin(new Login.Options(ADDRESS + "/callback"));
				begin(x, new Session(s.login(), null));
				redirect(x, s.url());
			}
			case "GET /callback" -> {
				var login = session(x).login;
				SESSIONS.remove(cookie(x));
				if (login == null) throw new Answer(400, "Please start again.");
				try {
					begin(x, new Session(null, WARDREEVE.finish(login, x.getRequestURI().getRawQuery()))); // a new ID, so that nobody can prepare one
				} catch (WardreeveException e) {
					e.printStackTrace();
					throw new Answer(403, "You are not signed in.");
				}
				redirect(x, "/");
			}
			case "GET /logout" -> {
				SESSIONS.remove(cookie(x));
				redirect(x, WARDREEVE.signOutUrl(ADDRESS + "/"));
			}
			case "POST /signed-out" -> { // Wardreeve says when a session ended elsewhere
				try {
					var out = WARDREEVE.signedOut(field(x, "logout_token"));
					SESSIONS.values().removeIf(s -> s.who != null && (out.session() != null ? out.session().equals(s.who.session()) : out.subject().equals(s.who.subject())));
				} catch (WardreeveException.Token e) {
					throw new Answer(400, "");
				}
				x.getResponseHeaders().set("Cache-Control", "no-store");
				send(x, 200, "");
			}
			case "GET /documents" -> {
				var may = WARDREEVE.listObjects(Question.by(person(x), "read", new Resource("docs.document", "*")));
				// where policies need attributes, check those that are ASK
				send(x, 200, DOCUMENTS.keySet().stream().filter(id -> may.allows(new Ref("docs.document", id)) == Objects.Answer.YES).map(App::document).collect(Collectors.joining(",", "[", "]")));
			}
			case "POST /documents" -> {
				var who = person(x);
				var id = UUID.randomUUID().toString();
				var title = field(x, "title");
				WARDREEVE.write("docs", List.of(new Tuple(new Ref("docs.document", id), "owner", new Ref("user", who))), List.of());
				DOCUMENTS.put(id, title);
				send(x, 201, "{\"id\":\"" + id + "\"}");
			}
			default -> {
				if (path.startsWith("/documents/")) {
					var id = path.substring("/documents/".length());
					if (!WARDREEVE.check(Question.by(person(x), "read", new Resource("docs.document", id))).allowed()) throw new Answer(403, "You may not see this.");
					send(x, 200, document(id));
				} else if (path.startsWith("/api/documents/")) { // the same for programs that bring an access token
					var id = path.substring("/api/documents/".length());
					var token = bearer(x);
					if (!WARDREEVE.check(Question.byToken(token, "read", new Resource("docs.document", id))).allowed()) throw new Answer(403, "You may not see this.");
					send(x, 200, document(id));
				} else throw new Answer(404, "There is no such page.");
			}
		}
	}

	static String bearer(HttpExchange x) {
		var h = x.getRequestHeaders().getFirst("Authorization");
		x.getResponseHeaders().set("WWW-Authenticate", "Bearer");
		if (h == null || !h.regionMatches(true, 0, "Bearer ", 0, 7)) throw new Answer(401, "An access token is needed.");
		try {
			WARDREEVE.verify(h.substring(7));
		} catch (WardreeveException.Token e) {
			throw new Answer(401, "The access token is not valid.");
		}
		x.getResponseHeaders().remove("WWW-Authenticate");
		return h.substring(7);
	}

	static String document(String id) { return "{\"title\":\"" + DOCUMENTS.getOrDefault(id, "").replace("\\", "\\\\").replace("\"", "\\\"") + "\"}"; }

	static String cookie(HttpExchange x) {
		for (var c : x.getRequestHeaders().getOrDefault("Cookie", List.of())) for (var p : c.split("; ")) if (p.startsWith("session=")) return p.substring(8);
		return "";
	}

	static Session session(HttpExchange x) { return SESSIONS.getOrDefault(cookie(x), new Session(null, null)); }

	static String person(HttpExchange x) {
		if (session(x).who == null) throw new Answer(401, "Please sign in.");
		return session(x).who.subject();
	}

	static void begin(HttpExchange x, Session s) {
		var id = UUID.randomUUID().toString(); // 122 bits from a SecureRandom
		SESSIONS.put(id, s);
		x.getResponseHeaders().add("Set-Cookie", "session=" + id + "; Path=/; HttpOnly; SameSite=Lax" + (ADDRESS.startsWith("https:") ? "; Secure" : ""));
	}

	static String field(HttpExchange x, String name) throws IOException {
		for (var p : new String(x.getRequestBody().readNBytes(1 << 16), StandardCharsets.UTF_8).split("&")) if (p.startsWith(name + "=")) return URLDecoder.decode(p.substring(name.length() + 1), StandardCharsets.UTF_8);
		return "";
	}

	static void redirect(HttpExchange x, String to) throws IOException {
		x.getResponseHeaders().set("Location", to);
		x.sendResponseHeaders(303, -1);
	}

	static void send(HttpExchange x, int status, String text) throws IOException {
		var b = text.getBytes(StandardCharsets.UTF_8);
		x.getResponseHeaders().set("Content-Type", text.startsWith("{") || text.startsWith("[") ? "application/json" : "text/plain; charset=utf-8");
		x.sendResponseHeaders(status, b.length == 0 ? -1 : b.length);
		if (b.length > 0) x.getResponseBody().write(b);
	}
}
