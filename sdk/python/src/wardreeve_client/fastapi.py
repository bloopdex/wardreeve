"""FastAPI dependencies.

    wardreeve = Client(...)
    signed_in = Bearer(wardreeve)

    @app.get("/documents/{id}")
    def read(id: str, access: Annotated[Access, Depends(Authorize(signed_in, "read", lambda r: Resource("docs.document", r.path_params["id"])))]): ...

The dependencies are plain functions, which FastAPI runs in its thread pool, so nothing blocks.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, Request

from . import Client, Decision, Question, Resource, TokenError


@dataclass(frozen=True)
class Access:
    token: str
    claims: dict[str, Any]
    decision: Decision | None = None


class Bearer:
    """Lets requests through that bring a good access token, and answers others with 401. described says that the
    application serves what client.describe returns, so that the answer can name it."""

    def __init__(self, client: Client, described: bool = False) -> None:
        self.client = client
        self.where = f'resource_metadata="{client.describe()[0]}"' if described else ""

    def __call__(self, request: Request) -> Access:
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise HTTPException(401, "An access token is needed.", {"WWW-Authenticate": f"Bearer {self.where}".strip()})
        try:
            return Access(token.strip(), self.client.verify(token.strip()))
        except TokenError:
            raise HTTPException(401, "The access token is not valid.", {"WWW-Authenticate": 'Bearer error="invalid_token"' + (f", {self.where}" if self.where else "")}) from None
        except Exception as e:
            raise HTTPException(503, "Access tokens cannot be checked right now.") from e


class Authorize:
    """Lets a request through if the person may do action on the resource that of finds in it.
    supports names the obligations that the endpoint carries out, from access.decision."""

    def __init__(self, bearer: Bearer, action: str, of: Callable[[Request], Resource], supports: Iterable[str] = ()) -> None:
        self.bearer, self.action, self.of, self.supports = bearer, action, of, list(supports)

    def __call__(self, request: Request) -> Access:
        a = self.bearer(request)
        try:
            d = self.bearer.client.check(Question(self.action, self.of(request), token=a.token, supports=self.supports))
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(503, "Access cannot be decided right now.") from e
        if d.allowed:
            return Access(a.token, a.claims, d)
        for o in d.required:  # RFC 9470: the application can ask the person to sign in again
            if o.kind == "require_aal" or (o.kind == "reauthenticate" and len(o.args) == 1):
                how = 'acr_values="aal2"' if o.kind == "require_aal" else f'max_age="{o.args[0]}"'
                raise HTTPException(401, d.message or "You may not do this.", {"WWW-Authenticate": f'Bearer error="insufficient_user_authentication", {how}'})
        raise HTTPException(403, d.message or "You may not do this.")
