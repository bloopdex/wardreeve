package io.github.bloopdex.wardreeve;

/**
 * Lets requests through that bring a good access token, in any framework:
 *
 * <pre>{@code
 * var who = bearer.authorize(request.getHeader("Authorization"), "read", new Resource("docs.document", id));
 * }</pre>
 *
 * The Refusal says how to answer a request that must not go on. An error is never a permit. The integration guide shows it with Spring.
 */
public final class Bearer {
	private final Wardreeve wardreeve;
	private final String where;

	public Bearer(Wardreeve wardreeve) { this(wardreeve, false); }

	/** @param described the application serves what Wardreeve.describe returns, so that a refusal can name it */
	public Bearer(Wardreeve wardreeve, boolean described) {
		this.wardreeve = wardreeve;
		where = described ? "resource_metadata=\"" + wardreeve.describe().address() + "\"" : "";
	}

	/** @param authorization the header of the request, or null */
	public Access authenticate(String authorization) {
		var token = authorization != null && authorization.regionMatches(true, 0, "Bearer ", 0, 7) ? authorization.substring(7).strip() : "";
		if (token.isEmpty()) throw new Refusal(401, "invalid_token", "An access token is needed.", ("Bearer " + where).strip(), null);
		try {
			return new Access(token, wardreeve.verify(token), null);
		} catch (WardreeveException.Token e) {
			throw new Refusal(401, "invalid_token", "The access token is not valid.", "Bearer error=\"invalid_token\"" + (where.isEmpty() ? "" : ", " + where), e);
		} catch (WardreeveException e) {
			throw new Refusal(503, "unavailable", "Access tokens cannot be checked right now.", null, e);
		}
	}

	/**
	 * The same, and only if whoever brings the token may do that.
	 *
	 * @param supports the kinds of obligations that the application carries out, from the decision
	 */
	public Access authorize(String authorization, String action, Resource resource, String... supports) {
		var who = authenticate(authorization);
		Decision d;
		try {
			d = wardreeve.check(Question.byToken(who.token(), action, resource).withSupports(supports));
		} catch (WardreeveException e) {
			throw new Refusal(503, "unavailable", "Access cannot be decided right now.", null, e);
		}
		if (d.allowed()) return new Access(who.token(), who.claims(), d);
		var why = d.message().isEmpty() ? "You may not do this." : d.message();
		for (var o : d.required()) { // RFC 9470: the application can ask the person to sign in again
			var how = o.kind().equals("require_aal") ? "acr_values=\"aal2\"" : o.kind().equals("reauthenticate") && o.args().size() == 1 ? "max_age=\"" + o.args().get(0) + "\"" : null;
			if (how != null) throw new Refusal(401, "step_up_required", why, "Bearer error=\"insufficient_user_authentication\", " + how, null);
		}
		throw new Refusal(403, d.reason().isEmpty() ? "forbidden" : d.reason(), why, null, null);
	}
}
