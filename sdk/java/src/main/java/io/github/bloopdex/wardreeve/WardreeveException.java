package io.github.bloopdex.wardreeve;

import java.util.List;
import java.util.Map;

/** Something went wrong. It is never a permit. {@link #status()} is 0 if the server did not refuse but could not be reached or understood. */
public class WardreeveException extends RuntimeException {
	private static final long serialVersionUID = 1;
	private final int status;
	private final String code;
	private final transient List<Obligation> required;
	private final String requestId;

	WardreeveException(String message) { this(message, null); }

	WardreeveException(String message, Throwable cause) {
		super("wardreeve: " + message, cause);
		status = 0;
		code = "";
		required = List.of();
		requestId = "";
	}

	/** A refusal by the server (RFC 9457). */
	WardreeveException(int status, Map<String, Object> body, String requestId) {
		super("wardreeve: " + body.getOrDefault("detail", "the server answered with an error") + " (" + body.getOrDefault("code", "http") + ", " + status + ")");
		this.status = status;
		this.requestId = requestId;
		code = String.valueOf(body.getOrDefault("code", "http"));
		required = Obligation.list(body.get("required"));
	}

	public int status() { return status; }

	public String code() { return code; }

	/** Under which the server's log has the request, or empty. */
	public String requestId() { return requestId; }

	/** What the person would have to do. */
	public List<Obligation> required() { return required == null ? List.of() : required; }

	/** A token is not good, for whatever reason. */
	public static final class Token extends WardreeveException {
		private static final long serialVersionUID = 1;

		Token() { super("the token is not valid"); }
	}

	/** A message to a webhook is not from Wardreeve, or not of these minutes. Answer it with 400. */
	public static final class Webhook extends WardreeveException {
		private static final long serialVersionUID = 1;

		Webhook() { super("the message of the webhook is not genuine"); }
	}

	/** A refusal by the token or authorization endpoint. */
	public static final class OAuth extends WardreeveException {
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
