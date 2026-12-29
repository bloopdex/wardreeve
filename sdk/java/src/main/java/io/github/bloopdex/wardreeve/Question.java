package io.github.bloopdex.wardreeve;

import java.util.List;
import java.util.Map;

/**
 * May somebody do something?
 *
 * @param token the person's access token: identity and sign-in are taken from it
 * @param principal or the ID of a user or service
 * @param supports kinds of obligations this application carries out
 */
public record Question(String token, String principal, String action, Resource resource, Map<String, Object> context, List<String> supports, String capability, String onBehalfOf, boolean explain) {
	public static Question byToken(String token, String action, Resource resource) { return new Question(token, null, action, resource, null, null, null, null, false); }

	public static Question by(String principal, String action, Resource resource) { return new Question(null, principal, action, resource, null, null, null, null, false); }

	public Question withContext(Map<String, Object> context) { return new Question(token, principal, action, resource, context, supports, capability, onBehalfOf, explain); }

	public Question withSupports(String... kinds) { return new Question(token, principal, action, resource, context, List.of(kinds), capability, onBehalfOf, explain); }

	Map<String, Object> json() {
		return Json.object("token", token, "principal", principal, "action", action, "resource", resource.json(), "context", context, "supports", supports, "capability", capability, "on_behalf_of", onBehalfOf, "explain", explain ? true : null);
	}

	@Override public String toString() { return "Question[" + principal + ", " + action + ", " + resource + "]"; } // tokens do not belong in a log
}
