"""Requests with access tokens, for any framework: admit lets one through or raises a Refusal, which says how to
answer. wardreeve_client.fastapi, .flask and .django use it.

    access = admit(wardreeve, request.headers.get("Authorization"), "read", Resource("docs.document", id))
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from http import HTTPStatus
from typing import Any

from . import Client, Decision, Question, Resource, TokenError


@dataclass(frozen=True)
class Access:
    """Who makes a request, and the permit if one was asked for."""

    token: str = field(repr=False)
    claims: dict[str, Any]
    decision: Decision | None = None

    def _after(self, before: object) -> Access:
        """This one, with what the permit of a guard further out asks for."""
        if not isinstance(before, Access) or before.decision is None:
            return self
        d = self.decision
        return replace(self, decision=replace(d, obligations=[*before.decision.obligations, *d.obligations]) if d else before.decision)


class Refusal(Exception):
    """A request that must not go on, and how to answer it: 401, 403, or 503 if Wardreeve cannot be asked."""

    def __init__(self, status: int, code: str, detail: str, challenge: str = "") -> None:
        super().__init__(detail)
        self.status, self.code, self.detail = status, code, detail
        self.headers = {"WWW-Authenticate": challenge} if challenge else {}

    @property
    def body(self) -> str:
        """For the content type application/problem+json."""
        return json.dumps({"type": "about:blank", "title": HTTPStatus(self.status).phrase, "status": self.status, "code": self.code, "detail": self.detail}, ensure_ascii=False)


def admit(client: Client, authorization: str | None, action: str = "", resource: Resource | None = None, supports: Iterable[str] = (), *, described: bool = False) -> Access:
    """Lets a request through that brings a good access token, and with an action only if whoever brings it may do that.
    authorization is its header; supports names the obligations that the application carries out, from the decision;
    described says that it serves what client.describe returns, so that a refusal can name it."""
    if bool(action) != (resource is not None):
        raise ValueError("wardreeve: an action needs a resource, and a resource an action")
    where = f'resource_metadata="{client.describe()[0]}"' if described else ""
    scheme, _, token = (authorization or "").partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        raise Refusal(401, "invalid_token", "An access token is needed.", f"Bearer {where}".strip())
    try:
        access = Access(token, client.verify(token))
    except TokenError:
        raise Refusal(401, "invalid_token", "The access token is not valid.", 'Bearer error="invalid_token"' + (f", {where}" if where else "")) from None
    except Exception as e:
        raise Refusal(503, "unavailable", "Access tokens cannot be checked right now.") from e
    if resource is None:
        return access
    try:
        d = client.check(Question(action, resource, token=token, supports=list(supports)))
    except Exception as e:
        raise Refusal(503, "unavailable", "Access cannot be decided right now.") from e
    if d.allowed:
        return Access(token, access.claims, d)
    why = d.message or "You may not do this."
    for o in d.required:  # RFC 9470: the application can ask the person to sign in again
        if o.kind == "require_aal" or (o.kind == "reauthenticate" and len(o.args) == 1):
            how = 'acr_values="aal2"' if o.kind == "require_aal" else f'max_age="{o.args[0]}"'
            raise Refusal(401, "step_up_required", why, f'Bearer error="insufficient_user_authentication", {how}')
    raise Refusal(403, d.reason or "forbidden", why)
