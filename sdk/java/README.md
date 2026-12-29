# wardreeve-client for Java and Kotlin

```sh
curl -LO https://github.com/bloopdex/wardreeve/releases/download/v1.0.0-beta.2/wardreeve-client-1.0.0-beta.2.jar
mvn install:install-file -Dfile=wardreeve-client-1.0.0-beta.2.jar      # then io.github.bloopdex:wardreeve-client:1.0.0-beta.2
```

```java
var wardreeve = new Wardreeve("https://id.example.com/t/acme", Wardreeve.Options.client(id, secret).withAudience("https://docs.example.com"));
var decision = wardreeve.check(Question.byToken(token, "read", new Resource("docs.document", "1")));
if (!decision.allowed()) { /* ... */ }
```

See [the overview of all libraries](https://github.com/bloopdex/wardreeve/tree/main/sdk) and `example/App.java`.
