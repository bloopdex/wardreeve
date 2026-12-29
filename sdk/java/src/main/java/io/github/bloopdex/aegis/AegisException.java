package io.github.bloopdex.aegis;

import java.util.List;
import java.util.Map;

/** Something went wrong. It is never a permit. {@link #status()} is 0 if the server did not refuse but could not be reached or understood. */
public class AegisException extends RuntimeException {
	private static final long serialVersionUID = 1;
	private final int status;
	private final String code;
	private final transient List<Obligation> required;

	AegisException(String message) { this(message, null); }

	AegisException(String message, Throwable cause) {
		super("aegis: " + message, cause);
		status = 0;
		code = "";
		required = List.of();
	}

	/** A refusal by the server (RFC 9457). */
	AegisException(int status, Map<String, Object> body) {
		super("aegis: " + body.getOrDefault("detail", "the server answered with an error") + " (" + body.getOrDefault("code", "http") + ", " + status + ")");
		this.status = status;
		code = String.valueOf(body.getOrDefault("code", "http"));
		required = Obligation.list(body.get("required"));
	}

	public int status() { return status; }

	public String code() { return code; }

	/** What the person would have to do. */
	public List<Obligation> required() { return required == null ? List.of() : required; }

	/** A token is not good, for whatever reason. */
	public static final class Token extends AegisException {
		private static final long serialVersionUID = 1;

		Token() { super("the token is not valid"); }
	}

	/** A refusal by the token or authorization endpoint. */
	public static final class OAuth extends AegisException {
		private static final long serialVersionUID = 1;
		private final String error;

		OAuth(String error, String detail) {
			super(detail + " (" + error + ")");
			this.error = error;
		}

		/** The error code of OAuth 2.0, such as access_denied. */
		public String error() { return error; }
	}
}
