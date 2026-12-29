"""Gives a person a document and asks whether they may read it."""

import os

from wardreeve_client import Client, Question, Ref, Resource, Subject, Tuple

wardreeve = Client(
    os.environ["WARDREEVE_ISSUER"],
    client_id=os.environ["WARDREEVE_CLIENT_ID"],
    client_secret=os.environ["WARDREEVE_CLIENT_SECRET"],
)
person = os.environ["WARDREEVE_PERSON"]  # the ID of a user, as in "sub"

wardreeve.write("docs", add=[Tuple(Ref("docs.document", "1"), "owner", Subject("user", person))])

# Raises if there is no answer: an error is never a permit.
decision = wardreeve.check(
    Question("read", Resource("docs.document", "1"), principal=person)  # or token=: the access token of a request
)
print("allowed:", str(decision.allowed).lower(), decision.reason)
