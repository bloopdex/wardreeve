package io.github.bloopdex.wardreeve;

import java.util.Map;

/** Answers a step of a sign-in with one of its methods. */
public final class Answer {
	final Map<String, Object> json;

	private Answer(Object... pairs) { json = Json.object(pairs); }

	/** @param login a username or email address, or null if it is known who it is */
	public static Answer password(String login, String password) { return new Answer("method", "password", "login", login, "password", password); }

	/** @param method totp, sms, email or recovery */
	public static Answer code(String method, String code) { return new Answer("method", method, "code", code); }

	/** @param response what the browser returned */
	public static Answer passkey(Map<String, Object> response) { return new Answer("method", "passkey", "response", response); }

	public static Answer newPassword(String password) { return new Answer("method", "new_password", "password", password); }

	/** @param name of the new passkey
	 * @param response what the browser returned */
	public static Answer enrollPasskey(String name, Map<String, Object> response) { return new Answer("method", "enroll_passkey", "name", name, "response", response); }

	/** @param code the first one of the new authenticator app */
	public static Answer enrollTotp(String code) { return new Answer("method", "enroll_totp", "code", code); }

	/** @param query what came from the provider to the return address */
	public static Answer provider(Map<String, String> query) { return new Answer("method", "provider", "query", query); }
}
