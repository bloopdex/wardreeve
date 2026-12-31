package io.github.bloopdex.wardreeve;

import java.util.Map;

/**
 * Who makes a request, as Bearer let it through.
 *
 * @param claims of the access token; see Wardreeve.verify
 * @param decision the permit, with its obligations; null if nothing was asked
 */
public record Access(String token, Map<String, Object> claims, Decision decision) {
	/** The only stable name of the person or service. */
	public String subject() { return Json.text(claims, "sub"); }

	@Override public String toString() { return "Access[" + subject() + "]"; } // tokens do not belong in a log
}
