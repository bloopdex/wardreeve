"""FastAPI dependencies.

    wardreeve = Client(...)
    signed_in = Bearer(wardreeve)

    @app.get("/documents/{id}")
    def read(id: str, access: Annotated[Access, Depends(Authorize(signed_in, "read", lambda r: Resource("docs.document", r.path_params["id"])))]): ...

The dependencies are plain functions, which FastAPI runs in its thread pool, so nothing blocks.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

from fastapi import HTTPException, Request

from . import Client, Resource
from .bearer import Access, Refusal, admit

__all__ = ["Access", "Authorize", "Bearer"]


class Bearer:
    """Lets requests through that bring a good access token, and answers others with 401. described says that the
    application serves what client.describe returns, so that the answer can name it."""

    def __init__(self, client: Client, described: bool = False) -> None:
        self.client, self.described = client, described

    def __call__(self, request: Request) -> Access:
        return self._admit(request)

    # What a router asks for and what the endpoint asks for come one after the other: the last has the obligations of all.
    def _admit(self, request: Request, action: str = "", resource: Resource | None = None, supports: Iterable[str] = ()) -> Access:
        try:
            request.state.wardreeve = admit(self.client, request.headers.get("Authorization"), action, resource, supports, described=self.described)._after(getattr(request.state, "wardreeve", None))
            return request.state.wardreeve  # type: ignore[no-any-return]
        except Refusal as e:
            raise HTTPException(e.status, e.detail, e.headers) from e


class Authorize:
    """Lets a request through if the person may do action on the resource that of finds in it.
    supports names the obligations that the endpoint carries out, from access.decision."""

    def __init__(self, bearer: Bearer, action: str, of: Callable[[Request], Resource], supports: Iterable[str] = ()) -> None:
        self.bearer, self.action, self.of, self.supports = bearer, action, of, list(supports)

    def __call__(self, request: Request) -> Access:
        return self.bearer._admit(request, self.action, self.of(request), self.supports)
