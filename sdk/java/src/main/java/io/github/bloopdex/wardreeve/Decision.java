package io.github.bloopdex.wardreeve;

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
}
