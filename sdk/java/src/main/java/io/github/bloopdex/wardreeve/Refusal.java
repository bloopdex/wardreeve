package io.github.bloopdex.wardreeve;

/** A request that must not go on, and how to answer it: 401, 403, or 503 if Wardreeve cannot be asked. The message is for the person. */
public final class Refusal extends RuntimeException {
	private static final long serialVersionUID = 1;

	private final int status;
	private final String code;
	private final String challenge;

	Refusal(int status, String code, String message, String challenge, Exception cause) {
		super(message, cause);
		this.status = status;
		this.code = code;
		this.challenge = challenge;
	}

	public int status() { return status; }

	/** What a program can go by. */
	public String code() { return code; }

	/** For the header WWW-Authenticate; null if there is nothing to say. */
	public String challenge() { return challenge; }
}
