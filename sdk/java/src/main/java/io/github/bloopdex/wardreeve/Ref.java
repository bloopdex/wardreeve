package io.github.bloopdex.wardreeve;

import java.util.List;
import java.util.Map;

/** The name of an object. */
public record Ref(String type, String id) {
	Map<String, Object> json() { return Map.of("type", type, "id", id); }

	static List<Ref> list(Object v) { return Json.list(v).stream().map(x -> new Ref((String) x.get("type"), (String) x.get("id"))).toList(); }
}
