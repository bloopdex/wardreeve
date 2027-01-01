package io.github.bloopdex.wardreeve;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The answer. Only allowed permits anything, together with its obligations.
 *
 * @param result allow, deny or indeterminate
 * @param required what would turn a refusal into a permit
 * @param obligations what must be done with a permit
 * @param explanation as in the API's description, or null
 */
public record Decision(boolean allowed, String result, String reason, String message, List<Obligation> required, List<Obligation> obligations, String revision, Object explanation) {
	static Decision of(Map<String, Object> x) {
		if (!(x.get("allowed") instanceof Boolean allowed)) throw new WardreeveException("the answer has no verdict");
		return new Decision(allowed, Json.text(x, "result"), Json.text(x, "reason"), Json.text(x, "message"), Obligation.list(x.get("required")), Obligation.list(x.get("obligations")), Json.text(x, "revision"), x.get("explanation"));
	}

	/**
	 * What the obligations mask_fields and limit_fields leave of a record: hidden fields are null, and if only some may be shown, the
	 * others are missing. Name both kinds in Question.supports. Only fields at the top are looked at.
	 *
	 * @throws IllegalStateException for a refusal, which shows nothing
	 */
	public Map<String, Object> visible(Map<String, ?> record) {
		if (!allowed) throw new IllegalStateException("a refusal shows nothing");
		List<String> only = null, hidden = List.of();
		for (var o : obligations) {
			if (o.kind().equals("limit_fields")) only = o.args(); // empty: two policies have no field in common, so nothing is left
			if (o.kind().equals("mask_fields")) {
				hidden = o.args();
				if (hidden.isEmpty()) throw new IllegalStateException("the decision does not say which fields to hide");
			}
		}
		var out = new LinkedHashMap<String, Object>();
		for (var e : record.entrySet()) if (only == null || only.contains(e.getKey())) out.put(e.getKey(), hidden.contains(e.getKey()) ? null : e.getValue());
		return out;
	}
}
