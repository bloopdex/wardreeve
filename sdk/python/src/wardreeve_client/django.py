"""A decorator for views of Django; for classes use django.utils.decorators.method_decorator.

    @requires(wardreeve, "read", lambda request, id: Resource("docs.document", id))
    def read(request, id):
        request.wardreeve.claims["sub"], request.wardreeve.decision

Without an action it asks only for a good access token. A view that takes changes with access tokens, and no cookies, also
needs csrf_exempt. Views that are coroutines work too: the question to Wardreeve is asked in a thread.
"""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable, Iterable
from typing import Any, TypeVar

from asgiref.sync import sync_to_async
from django.http import HttpRequest, HttpResponse

from . import Client, Resource
from .bearer import Access, Refusal, admit

__all__ = ["Access", "requires"]

View = TypeVar("View", bound=Callable[..., Any])


def requires(client: Client, action: str = "", of: Callable[..., Resource] | None = None, supports: Iterable[str] = (), *, described: bool = False) -> Callable[[View], View]:
    """Lets a request through if whoever makes it may do action on the resource that of makes from the arguments of the
    view. supports names the obligations that the view carries out, from request.wardreeve.decision.
    Under several of these it holds the innermost permit, with the obligations of all."""
    kinds = list(supports)
    if bool(action) != (of is not None):
        raise ValueError("wardreeve: an action needs a resource, and a resource an action")

    def refused(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse | None:
        try:
            request.wardreeve = admit(client, request.headers.get("Authorization"), action, of(request, *args, **kwargs) if of else None, kinds, described=described)._after(getattr(request, "wardreeve", None))
        except Refusal as e:
            return HttpResponse(e.body, status=e.status, headers=e.headers, content_type="application/problem+json")
        return None

    def decorate(view: View) -> View:
        if inspect.iscoroutinefunction(view):

            @functools.wraps(view)
            async def later(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
                return await sync_to_async(refused, thread_sensitive=False)(request, *args, **kwargs) or await view(request, *args, **kwargs)

            return later  # type: ignore[return-value]

        @functools.wraps(view)
        def wrapped(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
            return refused(request, *args, **kwargs) or view(request, *args, **kwargs)

        return wrapped  # type: ignore[return-value]

    return decorate
