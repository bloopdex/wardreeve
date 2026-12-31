package io.github.bloopdex.wardreeve;

import java.util.Map;

/**
 * What the application knows about the browser that it serves. Limits, risk rules, mails and the audit log go by it.
 *
 * @param device a random value of at least 20 characters that the application keeps in a cookie of this browser, or null
 * @param languages its header Accept-Language, or the language of the application's pages: reasons and mails come in it; or null
 */
public record Browser(String ip, String userAgent, String device, String languages) {
	public Browser(String ip, String userAgent, String device) { this(ip, userAgent, device, null); }

	Map<String, Object> json() { return Json.object("ip", ip, "user_agent", userAgent, "device", device); }
}
