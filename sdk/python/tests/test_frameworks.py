"""The same small API in every framework: tokens from the contract's server, decisions from a server here in the place
of an agent. Run: go run ./sdk/contract sdk/python python -m unittest discover tests"""

import json
import os
import threading
import unittest
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Annotated, Any

import httpx

from wardreeve_client import Client, Resource
from wardreeve_client.bearer import Refusal, admit

CASES = httpx.get(os.environ["WARDREEVE_CONTRACT"] + "/cases").json()
GOOD = next(x for x in CASES["verify"] if x["name"] == "good")
AWAY = next(x for x in CASES["verify"] if x["unavailable"])


class Decisions(BaseHTTPRequestHandler):
    answer: Any = None
    asked: Any = None

    def do_POST(self) -> None:
        Decisions.asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["requests"][0]
        body = json.dumps({"decisions": [Decisions.answer]}).encode()
        self.send_response(200 if Decisions.answer else 500)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: Any) -> None:
        pass


AGENT = HTTPServer(("127.0.0.1", 0), Decisions)
threading.Thread(target=AGENT.serve_forever, daemon=True).start()

Get = Callable[[str, dict[str, str]], httpx.Response]


def connect(issuer: str) -> Client:
    return Client(issuer, audience=CASES["audience"], agent=f"http://127.0.0.1:{AGENT.server_port}", attempts=1)


def document(key: str) -> Resource:
    return Resource("docs.document", key)


def fastapi(wardreeve: Client) -> Get:
    from fastapi import APIRouter, Depends, FastAPI
    from fastapi.testclient import TestClient

    # ---
    from wardreeve_client.fastapi import Access, Authorize, Bearer

    app = FastAPI()
    may_read = Authorize(Bearer(wardreeve), "read", lambda r: document(r.path_params["id"]), supports=["mask"])

    @app.get("/documents/{id}")
    def read(id: str, access: Annotated[Access, Depends(may_read)]) -> dict[str, Any]:
        return {"id": id, "sub": access.claims["sub"], "must": [o.kind for o in access.decision.obligations]}

    # ---
    may_list = Authorize(Bearer(wardreeve), "list", lambda r: document(r.path_params["id"]), supports=["mask"])
    router = APIRouter(dependencies=[Depends(may_list)])

    @router.get("/both/{id}")
    def both(id: str, access: Annotated[Access, Depends(may_read)]) -> list[str]:
        return [o.kind for o in access.decision.obligations]

    app.include_router(router)
    return lambda path, headers: TestClient(app).get(path, headers=headers)


def flask(wardreeve: Client) -> Get:
    import flask

    # ---
    from wardreeve_client.flask import requires

    app = flask.Flask(__name__)

    @app.get("/both/<id>")
    @requires(wardreeve, "read", lambda id: document(id), supports=["mask"])
    @requires(wardreeve, "list", lambda id: document(id), supports=["mask"])
    @requires(wardreeve)
    def both(id: str) -> list[str]:
        return [o.kind for o in flask.g.wardreeve.decision.obligations]

    @app.get("/documents/<id>")
    @requires(wardreeve, "read", lambda id: document(id), supports=["mask"])
    def read(id: str) -> dict[str, Any]:
        who = flask.g.wardreeve
        return {"id": id, "sub": who.claims["sub"], "must": [o.kind for o in who.decision.obligations]}

    # ---
    return lambda path, headers: httpx.Client(transport=httpx.WSGITransport(app=app), base_url="http://x").get(path, headers=headers)


def django(wardreeve: Client, later: bool = False) -> Get:
    import django
    from django.conf import settings
    from django.http import HttpRequest, JsonResponse
    from django.test import AsyncRequestFactory, RequestFactory

    if not settings.configured:
        settings.configure(ALLOWED_HOSTS=["*"])
        django.setup()

    # ---
    from wardreeve_client.django import requires

    @requires(wardreeve, "read", lambda request, id: document(id), supports=["mask"])
    def read(request: HttpRequest, id: str) -> JsonResponse:
        who = request.wardreeve
        return JsonResponse({"id": id, "sub": who.claims["sub"], "must": [o.kind for o in who.decision.obligations]})

    # ---
    @requires(wardreeve, "read", lambda request, id: document(id), supports=["mask"])
    async def read_later(request: HttpRequest, id: str) -> JsonResponse:
        return JsonResponse({"id": id, "sub": request.wardreeve.claims["sub"], "must": [o.kind for o in request.wardreeve.decision.obligations]})

    def get(path: str, headers: dict[str, str]) -> httpx.Response:
        import asyncio

        key = path.rsplit("/", 1)[1]
        r = asyncio.run(read_later(AsyncRequestFactory().get(path, headers=headers), id=key)) if later else read(RequestFactory().get(path, headers=headers), id=key)
        return httpx.Response(r.status_code, headers=dict(r.headers), content=r.content)

    return get


def starlette(wardreeve: Client) -> Get:
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route
    from starlette.testclient import TestClient

    # ---
    def read(request: Request) -> Response:  # not a coroutine: Starlette runs it in a thread
        id = request.path_params["id"]
        who = admit(wardreeve, request.headers.get("Authorization"), "read", document(id), supports=["mask"])
        return JSONResponse({"id": id, "sub": who.claims["sub"], "must": [o.kind for o in who.decision.obligations]})

    def refused(_: Request, e: Exception) -> Response:
        assert isinstance(e, Refusal)
        return Response(e.body, e.status, e.headers, "application/problem+json")

    app = Starlette(routes=[Route("/documents/{id}", read)], exception_handlers={Refusal: refused})
    # ---
    return lambda path, headers: TestClient(app).get(path, headers=headers)


class Frameworks(unittest.TestCase):
    def test_frameworks(self) -> None:
        for name, start in {"fastapi": fastapi, "flask": flask, "django": django, "django, async": lambda w: django(w, True), "starlette": starlette}.items():
            with self.subTest(name):
                self.behaves(start)

    def test_two_guards(self) -> None:
        Decisions.answer = {"allowed": True, "result": "allow", "reason": "permitted", "obligations": [{"kind": "mask"}]}
        for start in (flask, fastapi):
            r = start(connect(GOOD["issuer"]))("/both/7", {"Authorization": "Bearer " + GOOD["token"]})
            self.assertEqual(r.json(), ["mask", "mask"], start)

    def behaves(self, start: Callable[[Client], Get]) -> None:
        get = start(connect(GOOD["issuer"]))
        token = {"Authorization": "Bearer " + GOOD["token"]}

        def how(headers: dict[str, str], get: Get = get) -> tuple[int, str | None]:
            r = get("/documents/7", headers)
            return r.status_code, r.headers.get("WWW-Authenticate")

        Decisions.answer = {"allowed": True, "result": "allow", "reason": "permitted", "obligations": [{"kind": "mask"}]}
        r = get("/documents/7", token)
        self.assertEqual((r.status_code, r.json()), (200, {"id": "7", "sub": GOOD["subject"], "must": ["mask"]}))
        self.assertEqual(Decisions.asked, {"action": "read", "resource": {"type": "docs.document", "id": "7"}, "token": GOOD["token"], "supports": ["mask"]})

        Decisions.asked = None
        self.assertEqual(how({}), (401, "Bearer"))
        self.assertEqual(how({"Authorization": "Basic x"}), (401, "Bearer"))
        self.assertEqual(how({"Authorization": "Bearer x"}), (401, 'Bearer error="invalid_token"'))
        self.assertIsNone(Decisions.asked, "a decision without a good token")

        Decisions.answer = {"allowed": False, "result": "deny", "reason": "no_permission", "message": "Ask Olga."}
        self.assertEqual(how(token), (403, None))
        self.assertIn("Ask Olga.", get("/documents/7", token).text)
        Decisions.answer = {"allowed": False, "result": "deny", "reason": "no_permission", "required": [{"kind": "require_aal", "args": ["2"]}]}
        self.assertEqual(how(token), (401, 'Bearer error="insufficient_user_authentication", acr_values="aal2"'))
        Decisions.answer = None
        self.assertEqual(how(token), (503, None))
        self.assertEqual(how({"Authorization": "Bearer " + AWAY["token"]}, start(connect(AWAY["issuer"]))), (503, None))

    def test_refusal(self) -> None:
        wardreeve = connect(GOOD["issuer"])
        with self.assertRaises(ValueError):
            admit(wardreeve, "Bearer x", "read")
        described = Client(GOOD["issuer"], audience="https://api.test/v1")
        with self.assertRaises(Refusal) as e:
            admit(described, None, described=True)
        self.assertEqual(e.exception.headers, {"WWW-Authenticate": 'Bearer resource_metadata="https://api.test/.well-known/oauth-protected-resource/v1"'})
        self.assertEqual(json.loads(e.exception.body)["title"], "Unauthorized")
        self.assertNotIn(GOOD["token"], repr(admit(wardreeve, "bearer  " + GOOD["token"])))


if __name__ == "__main__":
    unittest.main()
