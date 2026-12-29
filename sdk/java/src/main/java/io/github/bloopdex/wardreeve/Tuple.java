package io.github.bloopdex.wardreeve;

import java.time.Instant;
import java.util.Map;

/**
 * A subject has a relation to an object.
 *
 * @param subjectRelation member, if the subject is a group's members; otherwise null
 * @param expiresAt or null
 */
public record Tuple(Ref object, String relation, Ref subject, String subjectRelation, Instant expiresAt) {
	public Tuple(Ref object, String relation, Ref subject) { this(object, relation, subject, null, null); }

	Map<String, Object> json() {
		return Json.object("object", object.json(), "relation", relation, "subject", Json.object("type", subject.type(), "id", subject.id(), "relation", subjectRelation), "expires_at", expiresAt == null ? null : expiresAt.toString());
	}
}
