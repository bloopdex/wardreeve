"""A decorator for Flask.

    @app.get("/documents/<id>")
    @requires(wardreeve, "read", lambda id: Resource("docs.document", id))
    def read(id):
        flask.g.wardreeve.claims["sub"], flask.g.wardreeve.decision

It belongs below the route. Without an action it asks only for a good access token.
"""

from __future__ import annotations

import functools
from collections.abc import Callable, Iterable
from typing import Any, TypeVar

import flask

from . import Client, Resource
from .bearer import Access, Refusal, admit

__all__ = ["Access", "requires"]

View = TypeVar("View", bound=Callable[..., Any])


def requires(client: Client, action: str = "", of: Callable[..., Resource] | None = None, supports: Iterable[str] = (), *, described: bool = False) -> Callable[[View], View]:
    """Lets a request through if whoever makes it may do action on the resource that of makes from the arguments of the
    view. supports names the obligations that the view carries out, from flask.g.wardreeve.decision.
    Under several of these it holds the innermost permit, with the obligations of all."""
    kinds = list(supports)
    if bool(action) != (of is not None):
        raise ValueError("wardreeve: an action needs a resource, and a resource an action")

    def decorate(view: View) -> View:
        @functools.wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            try:
                flask.g.wardreeve = admit(client, flask.request.headers.get("Authorization"), action, of(*args, **kwargs) if of else None, kinds, described=described)._after(getattr(flask.g, "wardreeve", None))
            except Refusal as e:
                return flask.Response(e.body, e.status, e.headers, content_type="application/problem+json")
            return flask.current_app.ensure_sync(view)(*args, **kwargs)

        return wrapped  # type: ignore[return-value]

    return decorate
