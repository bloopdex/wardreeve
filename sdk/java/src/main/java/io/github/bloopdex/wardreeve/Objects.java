package io.github.bloopdex.wardreeve;

import java.util.List;
import java.util.Map;

/** A filter for the application's own query: all, or inside one of under, or one of ids; without except. Check the conditional ones one by one. */
public record Objects(boolean all, boolean allConditional, List<String> ids, List<String> conditionalIds, List<Ref> under, List<Ref> underConditional, List<Ref> except, boolean complete, String revision) {
	static Objects of(Map<String, Object> x) {
		return new Objects(Boolean.TRUE.equals(x.get("all")), Boolean.TRUE.equals(x.get("all_conditional")), Json.strings(x.get("ids")), Json.strings(x.get("conditional_ids")), Ref.list(x.get("under")), Ref.list(x.get("under_conditional")), Ref.list(x.get("except")),
				Boolean.TRUE.equals(x.get("complete")), Json.text(x, "revision"));
	}
}
