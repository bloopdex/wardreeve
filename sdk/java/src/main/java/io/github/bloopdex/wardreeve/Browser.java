package io.github.bloopdex.wardreeve;

import java.util.Map;

/**
 * What the application knows about the browser that it serves. Limits, risk rules, mails and the audit log go by it.
 *
 * @param device a random value of at least 20 characters that the application keeps in a cookie of this browser, or null
 */
public record Browser(String ip, String userAgent, String device) {
	Map<String, Object> json() { return Json.object("ip", ip, "user_agent", userAgent, "device", device); }
}
