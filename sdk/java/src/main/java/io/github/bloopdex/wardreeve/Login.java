package io.github.bloopdex.wardreeve;

/**
 * A sign-in on its way. Keep it for this one browser, on the server or in an encrypted cookie, and give
 * it to finish. Whoever can change it can sign a person in to someone else's account.
 *
 * @param after seconds since 1970 after which the person must have signed in, or 0
 */
public record Login(String state, String nonce, String verifier, String redirect, boolean strong, long after) {
	/**
	 * How a person signs in.
	 *
	 * @param redirect the application's address for the answer, as registered
	 * @param scope or null for "openid profile email"
	 * @param strong with two factors
	 * @param fresh sign in again even if there is a session
	 * @param maxAge seconds: sign in again if the last time is longer ago; or 0
	 * @param silent fail with login_required instead of showing a page
	 * @param hint a username or email address to fill in, or null
	 * @param create show the registration first, if the tenant allows it
	 */
	public record Options(String redirect, String scope, boolean strong, boolean fresh, long maxAge, boolean silent, String hint, boolean create) {
		public Options(String redirect, String scope, boolean strong, boolean fresh, long maxAge, boolean silent, String hint) { this(redirect, scope, strong, fresh, maxAge, silent, hint, false); }

		public Options(String redirect) { this(redirect, null, false, false, 0, false, null); }
	}

	/** The address to send the browser to, and what to keep until it comes back. */
	public record Start(String url, Login login) {}
}
