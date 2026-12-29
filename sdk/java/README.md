# aegis-client for Java and Kotlin

```java
var aegis = new Aegis("https://id.example.com/t/acme", Aegis.Options.client(id, secret).withAudience("https://docs.example.com"));
var decision = aegis.check(Question.byToken(token, "read", new Resource("docs.document", "1")));
if (!decision.allowed()) { /* ... */ }
```

See [the overview of all libraries](https://github.com/bloopdex/aegis/tree/main/sdk) and `example/App.java`.
