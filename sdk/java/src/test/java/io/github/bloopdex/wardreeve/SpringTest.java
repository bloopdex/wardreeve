package io.github.bloopdex.wardreeve;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.web.server.context.WebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/** What the integration guide shows for Spring Boot, in a whole application: tokens from the contract's server, decisions from a server here in the place of an agent. */
class SpringTest {
	static volatile String decision, asked, issuer, agent;

	// ---
	@Configuration
	static class Wardreeves {
		@Bean Bearer bearer() { return new Bearer(new Wardreeve(issuer, Wardreeve.Options.client("my-client", null).withAudience("https://api.test").withAgent(agent, "").withAttempts(1))); }
	}

	@RestController
	static class Documents {
		private final Bearer bearer;

		Documents(Bearer bearer) { this.bearer = bearer; }

		@GetMapping("/documents/{id}")
		Map<String, Object> read(@PathVariable("id") String id, @RequestHeader(name = "Authorization", required = false) String authorization) {
			var who = bearer.authorize(authorization, "read", new Resource("docs.document", id), "mask");
			return Map.of("id", id, "sub", who.subject(), "must", who.decision().obligations().get(0).kind());
		}
	}

	@RestControllerAdvice
	static class Refusals {
		@ExceptionHandler ResponseEntity<ProblemDetail> refused(Refusal e) {
			var problem = ProblemDetail.forStatus(e.status());
			problem.setDetail(e.getMessage());
			problem.setProperty("code", e.code());
			var answer = ResponseEntity.status(e.status());
			if (e.challenge() != null) answer.header(HttpHeaders.WWW_AUTHENTICATE, e.challenge());
			return answer.body(problem);
		}
	}
	// ---

	@Configuration @EnableAutoConfiguration @Import({Wardreeves.class, Documents.class, Refusals.class})
	static class App {}

	static ConfigurableApplicationContext start(String from) {
		issuer = from;
		var app = new SpringApplication(App.class);
		app.setLogStartupInfo(false);
		return app.run("--server.port=0", "--server.address=127.0.0.1", "--logging.level.root=ERROR", "--spring.main.banner-mode=off");
	}

	static HttpResponse<String> get(ConfigurableApplicationContext app, String authorization) throws Exception {
		var r = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + ((WebServerApplicationContext) app).getWebServer().getPort() + "/documents/7"));
		if (authorization != null) r.header("Authorization", authorization);
		return HttpClient.newHttpClient().send(r.build(), HttpResponse.BodyHandlers.ofString());
	}

	static List<Object> how(HttpResponse<String> r) { return List.of(r.statusCode(), r.headers().firstValue("WWW-Authenticate").orElse("")); }

	static Map<String, Object> verify(String name) { return Json.list(ContractTest.CASES.get("verify")).stream().filter(x -> name.equals(x.get("name"))).findFirst().orElseThrow(); }

	@Test void requests() throws Exception {
		var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.createContext("/", x -> {
			asked = new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
			var b = ("{\"decisions\":[" + decision + "]}").getBytes(StandardCharsets.UTF_8);
			x.sendResponseHeaders(decision.isEmpty() ? 500 : 200, b.length);
			x.getResponseBody().write(b);
			x.close();
		});
		server.start();
		agent = "http://127.0.0.1:" + server.getAddress().getPort();
		var good = verify("good");
		var token = "Bearer " + good.get("token");
		try (var app = start((String) good.get("issuer"))) {
			decision = "{\"allowed\":true,\"obligations\":[{\"kind\":\"mask\"}]}";
			var r = get(app, token);
			assertEquals(200, r.statusCode(), r.body());
			assertEquals(Map.of("id", "7", "sub", good.get("subject"), "must", "mask"), Json.parse(r.body()));
			assertTrue(asked.contains("\"supports\":[\"mask\"]"), asked);

			asked = null;
			assertEquals(List.of(401, "Bearer"), how(get(app, null)));
			assertEquals(List.of(401, "Bearer"), how(get(app, "Basic x")));
			assertEquals(List.of(401, "Bearer error=\"invalid_token\""), how(get(app, "Bearer x")));
			assertNull(asked, "a decision without a good token");

			decision = "{\"allowed\":false,\"message\":\"Ask Olga.\"}";
			var no = get(app, token);
			assertEquals(List.of(403, ""), how(no));
			assertTrue(no.body().contains("Ask Olga."), no.body());
			decision = "{\"allowed\":false,\"required\":[{\"kind\":\"require_aal\",\"args\":[\"2\"]}]}";
			assertEquals(List.of(401, "Bearer error=\"insufficient_user_authentication\", acr_values=\"aal2\""), how(get(app, token)));
			decision = "";
			assertEquals(List.of(503, ""), how(get(app, token)));
		}
		var away = verify("the keys cannot be fetched");
		try (var app = start((String) away.get("issuer"))) {
			assertEquals(List.of(503, ""), how(get(app, "Bearer " + away.get("token"))));
		}
		server.stop(0);
	}
}
