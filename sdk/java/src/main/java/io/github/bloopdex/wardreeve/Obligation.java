package io.github.bloopdex.wardreeve;

import java.util.List;

/** A condition of a permit. */
public record Obligation(String kind, List<String> args) {
	static List<Obligation> list(Object v) {
		return Json.list(v).stream().map(x -> new Obligation((String) x.get("kind"), Json.strings(x.get("args")))).toList();
	}
}
