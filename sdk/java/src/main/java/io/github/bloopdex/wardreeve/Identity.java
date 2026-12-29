package io.github.bloopdex.wardreeve;

import java.util.List;
import java.util.Map;

/**
 * The person who signed in.
 *
 * @param subject the user's ID; the only stable name
 * @param claims everything that the server said
 * @param tokens the answer of the token endpoint
 */
public record Identity(String subject, String session, String username, String name, String email, boolean emailVerified, List<String> groups, List<String> roles, Map<String, Object> claims, Map<String, Object> tokens) {
	@Override public String toString() { return "Identity[" + subject + ", " + username + "]"; } // tokens do not belong in a log
}
