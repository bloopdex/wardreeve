package io.github.bloopdex.wardreeve;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;
import java.util.function.UnaryOperator;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Reads the messages of a webhook. */
public final class Webhook {
	private Webhook() {}

	/**
	 * Returns the event: id, type (such as user.created), at, actor, target, outcome and data. Delivery is at least once: ignore an ID that you have seen.
	 *
	 * @param secret as it was shown when the webhook was made (whsec_...)
	 * @param header gives a header of the request by its name, or null, such as request::getHeader
	 * @param body of the request, as it came
	 * @throws WardreeveException.Webhook if it is not from Wardreeve, or not of these minutes
	 */
	public static Map<String, Object> read(String secret, UnaryOperator<String> header, byte[] body) {
		byte[] key;
		try {
			key = Base64.getDecoder().decode(secret.startsWith("whsec_") ? secret.substring(6) : secret);
		} catch (IllegalArgumentException e) {
			key = new byte[0];
		}
		if (key.length == 0) throw new IllegalArgumentException("wardreeve: this is no secret of a webhook");
		String id = header.apply("webhook-id"), at = header.apply("webhook-timestamp"), signatures = header.apply("webhook-signature");
		if (id == null || at == null || signatures == null || !at.matches("[0-9]{1,12}") || Math.abs(System.currentTimeMillis() / 1000 - Long.parseLong(at)) > 300) throw new WardreeveException.Webhook();
		byte[] mark;
		try {
			var mac = Mac.getInstance("HmacSHA256");
			mac.init(new SecretKeySpec(key, "HmacSHA256"));
			mac.update((id + "." + at + ".").getBytes(StandardCharsets.UTF_8));
			mark = ("v1," + Base64.getEncoder().encodeToString(mac.doFinal(body))).getBytes(StandardCharsets.UTF_8);
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
		for (var s : signatures.split(" ")) { // two while a secret changes
			if (!MessageDigest.isEqual(s.getBytes(StandardCharsets.UTF_8), mark)) continue;
			var event = Json.parse(new String(body, StandardCharsets.UTF_8));
			if (event != null && event.get("type") instanceof String) return event;
		}
		throw new WardreeveException.Webhook();
	}
}
