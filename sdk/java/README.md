# wardreeve-client for Java and Kotlin

```java
var wardreeve = new Wardreeve("https://id.example.com/t/acme", Wardreeve.Options.client(id, secret).withAudience("https://docs.example.com"));
var decision = wardreeve.check(Question.byToken(token, "read", new Resource("docs.document", "1")));
if (!decision.allowed()) { /* ... */ }
```

See [the overview of all libraries](https://github.com/bloopdex/wardreeve/tree/main/sdk) and `example/App.java`.
