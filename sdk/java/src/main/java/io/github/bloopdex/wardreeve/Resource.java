package io.github.bloopdex.wardreeve;

import java.util.List;
import java.util.Map;

/** What somebody wants to act on. The type is application.type, such as docs.document. */
public record Resource(String type, String id, Map<String, Object> attributes, List<Ref> parents) {
	public Resource(String type, String id) { this(type, id, null, null); }

	Map<String, Object> json() {
		return Json.object("type", type, "id", id, "attributes", attributes, "parents", parents == null ? null : parents.stream().map(Ref::json).toList());
	}
}
