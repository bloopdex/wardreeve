"""A small application: people sign in with Wardreeve, and Wardreeve decides who may see which document. Its
settings come from the environment; see ../../README.md. Run: python example/app.py"""

import os
import secrets
import uuid
from typing import Annotated, Any
from urllib.parse import urlsplit

import uvicorn
from fastapi import Depends, FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse, RedirectResponse

from wardreeve_client import Client, Question, Ref, Resource, Subject, TokenError, Tuple
from wardreeve_client.fastapi import Access, Authorize, Bearer

ADDRESS = os.environ["APP_ADDRESS"]  # http://localhost:8081
wardreeve = Client(os.environ["WARDREEVE_ISSUER"], client_id=os.environ["WARDREEVE_CLIENT_ID"], client_secret=os.environ["WARDREEVE_CLIENT_SECRET"], audience=os.environ["WARDREEVE_AUDIENCE"])
app = FastAPI()

# Sessions and documents live in memory here; keep them in your database.
sessions: dict[str, Any] = {}  # a Login on its way, or an Identity
documents: dict[str, dict[str, str]] = {}


def begin(response: Response, value: Any) -> Response:
    key = secrets.token_urlsafe(32)
    sessions[key] = value
    response.set_cookie("session", key, httponly=True, samesite="lax", secure=ADDRESS.startswith("https:"))
    return response


def person(request: Request) -> str:
    who = sessions.get(request.cookies.get("session", ""))
    if not hasattr(who, "subject"):
        raise HTTPException(401, "Please sign in.")
    return str(who.subject)


Person = Annotated[str, Depends(person)]


@app.get("/")
def home(request: Request) -> Response:
    return PlainTextResponse("Hello " + getattr(sessions.get(request.cookies.get("session", "")), "username", "stranger"))


@app.get("/login")
def login() -> Response:
    url, state = wardreeve.begin(ADDRESS + "/callback")
    return begin(RedirectResponse(url, 303), state)


@app.get("/callback")
def callback(request: Request) -> Response:
    state = sessions.pop(request.cookies.get("session", ""), None)
    if not hasattr(state, "verifier"):
        raise HTTPException(400, "Please start again.")
    try:
        who, _ = wardreeve.finish(state, request.url.query)
    except Exception as e:
        raise HTTPException(403, "You are not signed in.") from e
    return begin(RedirectResponse("/", 303), who)  # a new key, so that nobody can prepare one


@app.get("/logout")
def logout(request: Request) -> Response:
    sessions.pop(request.cookies.get("session", ""), None)
    return RedirectResponse(wardreeve.sign_out_url(ADDRESS + "/"), 303)


@app.post("/signed-out")
def signed_out(logout_token: Annotated[str, Form()]) -> Response:
    """Wardreeve says when a session ended elsewhere."""
    try:
        session, subject = wardreeve.signed_out(logout_token)
    except TokenError:
        raise HTTPException(400) from None
    for key, who in list(sessions.items()):
        if hasattr(who, "subject") and (who.session == session if session else who.subject == subject):
            sessions.pop(key, None)
    return Response(headers={"Cache-Control": "no-store"})


@app.get("/documents")
def list_documents(who: Person) -> list[dict[str, str]]:
    may = wardreeve.list_objects(Question("read", Resource("docs.document", "*"), principal=who))
    # where policies need attributes, ask check if allows is None
    return [d for i, d in documents.items() if may.allows(Ref("docs.document", i))]


@app.post("/documents", status_code=201)
def create(who: Person, title: Annotated[str, Form()]) -> dict[str, str]:
    key = str(uuid.uuid4())
    wardreeve.write("docs", add=[Tuple(Ref("docs.document", key), "owner", Subject("user", who))])
    documents[key] = {"title": title}
    return {"id": key}


@app.get("/documents/{key}")
def read(who: Person, key: str) -> dict[str, str] | None:
    d = wardreeve.check(Question("read", Resource("docs.document", key), principal=who))
    if not d.allowed:
        raise HTTPException(403, d.message or "You may not see this.")
    return documents.get(key)


may_read = Authorize(Bearer(wardreeve), "read", lambda r: Resource("docs.document", r.path_params["key"]))


@app.get("/api/documents/{key}")
def api_read(key: str, access: Annotated[Access, Depends(may_read)]) -> dict[str, str] | None:
    """The same for programs that bring an access token."""
    return documents.get(key)


if __name__ == "__main__":
    uvicorn.run(app, host="localhost", port=urlsplit(ADDRESS).port or 8081, log_level="warning")
