package io.github.bloopdex.wardreeve;

import java.util.List;
import java.util.Map;

/** A filter for the application's own query: one of ids; or all, or inside one of under, but then neither one of except nor inside one. Check the conditional ones one by one, also if all or under would include them. {@link #allows} does this for one object. */
public record Objects(boolean all, boolean allConditional, List<String> ids, List<String> conditionalIds, List<Ref> under, List<Ref> underConditional, List<Ref> except, boolean complete, String revision) {
	static Objects of(Map<String, Object> x) {
		return new Objects(Boolean.TRUE.equals(x.get("all")), Boolean.TRUE.equals(x.get("all_conditional")), Json.strings(x.get("ids")), Json.strings(x.get("conditional_ids")), Ref.list(x.get("under")), Ref.list(x.get("under_conditional")), Ref.list(x.get("except")),
				Boolean.TRUE.equals(x.get("complete")), Json.text(x, "revision"));
	}

	/** Whether an object is in the list. */
	public enum Answer {
		YES, NO,
		/** Only a check can tell. */
		ASK
	}

	/**
	 * Says whether an object is in the list.
	 * @param inside everything that it lies in, also the outer containers
	 */
	public Answer allows(Ref object, Ref... inside) {
		var in = List.of(inside);
		boolean sure = under.stream().anyMatch(in::contains), maybe = underConditional.stream().anyMatch(in::contains), refused = except.stream().anyMatch(in::contains);
		if (ids.contains(object.id())) return refused || maybe ? Answer.ASK : Answer.YES; // perhaps Wardreeve did not know that it lies there
		if (conditionalIds.contains(object.id()) || !complete) return Answer.ASK;
		if (refused || except.contains(object)) return sure || maybe ? Answer.ASK : Answer.NO; // what it lies in disagrees
		return maybe || allConditional ? Answer.ASK : all || sure ? Answer.YES : Answer.NO;
	}
}
