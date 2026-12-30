package io.github.bloopdex.wardreeve;

/** A sign-in on the application's own pages. Keep it on the server, or in an encrypted cookie, for this one browser. */
public record Attempt(String flow, String nonce, String verifier, boolean strong) {
	@Override public String toString() { return "Attempt[]"; } // secrets do not belong in a log
}
