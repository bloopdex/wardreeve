package io.github.bloopdex.wardreeve;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.text.ParseException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class Json {
	private Json() {}

	/** An object of names and values, without those that are null. */
	static Map<String, Object> object(Object... pairs) {
		var m = new LinkedHashMap<String, Object>();
		for (int i = 0; i < pairs.length; i += 2) if (pairs[i + 1] != null) m.put((String) pairs[i], pairs[i + 1]);
		return m;
	}

	/** The object in a text, or null. */
	static Map<String, Object> parse(String s) {
		try {
			return JSONObjectUtils.parse(s);
		} catch (ParseException e) {
			return null;
		}
	}

	@SuppressWarnings("unchecked")
	static List<Map<String, Object>> list(Object v) { return v instanceof List<?> l ? (List<Map<String, Object>>) l : List.of(); }

	static List<String> strings(Object v) { return v instanceof List<?> l ? l.stream().map(String::valueOf).toList() : List.of(); }

	static String text(Map<String, Object> m, String name) { return m.get(name) instanceof String s ? s : ""; }
}
