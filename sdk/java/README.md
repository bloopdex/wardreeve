# wardreeve-client for Java and Kotlin

From Maven Central:

```xml
<dependency>
  <groupId>io.github.bloopdex</groupId>
  <artifactId>wardreeve-client</artifactId>
  <version>1.0.0-beta.5</version>
</dependency>
```

```java
var wardreeve = new Wardreeve("https://id.example.com/t/acme", Wardreeve.Options.client(id, secret).withAudience("https://docs.example.com"));
var decision = wardreeve.check(Question.byToken(token, "read", new Resource("docs.document", "1")));
if (!decision.allowed()) { /* ... */ }
```

See [the overview of all libraries](https://github.com/bloopdex/wardreeve/tree/main/sdk) and `example/App.java`.
