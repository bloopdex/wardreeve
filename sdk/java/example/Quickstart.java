import io.github.bloopdex.wardreeve.Question;
import io.github.bloopdex.wardreeve.Ref;
import io.github.bloopdex.wardreeve.Resource;
import io.github.bloopdex.wardreeve.Tuple;
import io.github.bloopdex.wardreeve.Wardreeve;
import java.util.List;

/** Gives a person a document and asks whether they may read it. */
public class Quickstart {
	public static void main(String[] args) {
		var wardreeve = new Wardreeve(System.getenv("WARDREEVE_ISSUER"),
				Wardreeve.Options.client(System.getenv("WARDREEVE_CLIENT_ID"), System.getenv("WARDREEVE_CLIENT_SECRET")));
		var person = System.getenv("WARDREEVE_PERSON"); // the ID of a user, as in "sub"

		wardreeve.write("docs", List.of(new Tuple(new Ref("docs.document", "1"), "owner", new Ref("user", person))), List.of());

		// Throws if there is no answer: an error is never a permit.
		var decision = wardreeve.check(Question.by(person, "read", new Resource("docs.document", "1"))); // or byToken
		System.out.println("allowed: " + decision.allowed() + " " + decision.reason());
	}
}
