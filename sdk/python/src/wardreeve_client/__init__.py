"""Client for applications that use Wardreeve: it checks the access tokens that people bring, asks for
decisions, maintains relationships and signs people in.

    wardreeve = Client("https://id.example.com/t/acme", client_id=..., client_secret=..., audience="https://docs.example.com")
    d = wardreeve.check(Question("read", Resource("docs.document", id), token=token))
    if not d.allowed: ...  # an error is raised, and is never a permit

A client is safe to use from several threads. Its methods block: in async code call them with
asyncio.to_thread.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import random
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, urlencode, urlsplit

import httpx
import jwt

from ._own import Account, Attempt, Browser, Opened, Provider, SignIn, Stage, challenge, confirm

__all__ = ["Account", "Attempt", "Browser", "Client", "Decision", "Exchange", "Identity", "Login", "OAuthError", "Objects", "Obligation", "Opened", "Provider", "Question", "Ref", "Resource", "SignIn", "Stage", "Subject", "TokenError", "Tuple", "WardreeveError", "confirm"]

_SKEW = 30  # seconds that clocks may differ
_PASSING = (429, 502, 503, 504)  # statuses that another try may change
_dots = re.compile(r"(^|/)(\.|%2e){1,2}([/?#]|\Z)", re.IGNORECASE)  # steps in a path that lead to another address: what belongs there is an ID, and no ID looks like them


def _pause(n: int) -> float:
    """Seconds to wait after the nth try."""
    return 0.1 * 2.0**n * random.uniform(0.5, 1)


class WardreeveError(Exception):
    """A refusal by the server (RFC 9457)."""

    def __init__(self, status: int, body: Mapping[str, Any], request_id: str = "") -> None:
        self.status = status
        self.request_id = request_id  # under which the server's log has the request
        self.code = str(body.get("code", "http"))
        self.required = [Obligation(str(o.get("kind", "")), o.get("args") or []) for o in body.get("required") or []]
        self.findings = body.get("findings")
        super().__init__(f"wardreeve: {body.get('detail', 'the server answered with an error')} ({self.code}, {status})")


@dataclass(frozen=True)
class Exchange:
    """One request to the API and what came back. It holds no token and no body."""

    method: str
    path: str
    attempt: int  # 1 for the first
    status: int  # 0 without an answer
    request_id: str  # under which the server's log and audit log have it
    seconds: float
    error: Exception | None = None  # of the connection


class OAuthError(Exception):
    """A refusal by the token or authorization endpoint."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        super().__init__(f"wardreeve: {detail} ({code})")


class WebhookError(Exception):
    """A message that is not from Wardreeve, or not of these minutes. Answer it with 400."""

    def __init__(self) -> None:
        super().__init__("wardreeve: the message of the webhook is not genuine")


def webhook(secret: str, headers: Mapping[str, str], body: bytes) -> dict[str, Any]:
    """Reads a message of a webhook: id, type (such as user.created), at, actor, target, outcome and data. secret is the
    one that was shown when the webhook was made (whsec_...); headers those of the request, whose mapping must not care
    about capitals, as in every framework; body the bytes as they came. Delivery is at least once: ignore an ID that you
    have seen."""
    try:
        key = base64.b64decode(secret.removeprefix("whsec_"), validate=True)
    except binascii.Error:
        key = b""
    if not key:
        raise ValueError("wardreeve: this is no secret of a webhook")
    at = headers.get("webhook-timestamp") or ""
    if not (at.isascii() and at.isdigit() and len(at) <= 12) or abs(time.time() - int(at)) > 300:
        raise WebhookError
    mark = hmac.digest(key, f"{headers.get('webhook-id') or ''}.{at}.".encode() + body, "sha256")
    want = b"v1," + base64.b64encode(mark)
    if not any(hmac.compare_digest(s.encode(), want) for s in (headers.get("webhook-signature") or "").split()):  # two while a secret changes
        raise WebhookError
    try:
        event = json.loads(body)
    except ValueError:
        event = None
    if not isinstance(event, dict) or not isinstance(event.get("type"), str):
        raise WebhookError
    return event


class TokenError(Exception):
    """A token is not good, for whatever reason."""

    def __init__(self) -> None:
        super().__init__("wardreeve: the token is not valid")


@dataclass(frozen=True)
class Ref:
    type: str
    id: str


@dataclass(frozen=True)
class Resource:
    type: str  # application.type, such as docs.document
    id: str
    attributes: Mapping[str, Any] | None = None
    parents: Iterable[Ref] | None = None


@dataclass(frozen=True)
class Question:
    action: str
    resource: Resource
    token: str | None = field(default=None, repr=False)  # the person's access token: identity and sign-in are taken from it
    principal: str | None = None  # or the ID of a user or service
    context: Mapping[str, Any] | None = None
    supports: Iterable[str] | None = None  # kinds of obligations this application carries out
    capability: str | None = field(default=None, repr=False)
    on_behalf_of: str | None = None
    explain: bool | None = None


@dataclass(frozen=True)
class Obligation:
    kind: str
    args: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Decision:
    """The answer. Only allowed permits anything, together with its obligations."""

    allowed: bool
    result: str
    reason: str
    message: str = ""
    required: list[Obligation] = field(default_factory=list)  # what would turn a refusal into a permit
    obligations: list[Obligation] = field(default_factory=list)  # what must be done with a permit
    revision: str = ""
    policy_version: int = 0
    explanation: Any = None

    def visible(self, record: Mapping[str, Any]) -> dict[str, Any]:
        """What the obligations mask_fields and limit_fields leave of a record: hidden fields are None, and if only
        some may be shown, the others are missing. Name both kinds in supports. Only fields at the top are looked at.
        A refusal raises ValueError."""
        if self.allowed is not True:
            raise ValueError("wardreeve: a refusal shows nothing")
        # more than one of a kind, if several permits let a request through
        only, hidden = ([o.args for o in self.obligations if o.kind == kind] for kind in ("limit_fields", "mask_fields"))
        if [] in hidden:
            raise ValueError("wardreeve: the decision does not say which fields to hide")
        # [] in only: two policies have no field in common, so nothing is left
        return {k: None if any(k in h for h in hidden) else v for k, v in record.items() if all(k in o for o in only)}


@dataclass(frozen=True)
class Objects:
    """A filter for the application's own query: one of ids; or all, or inside one of under, but then
    neither one of except_ nor inside one. Check the conditional ones one by one, also if all or under
    would include them. allows does this for one object."""

    all: bool
    all_conditional: bool
    ids: list[str]
    conditional_ids: list[str]
    under: list[Ref]
    under_conditional: list[Ref]
    except_: list[Ref]
    complete: bool
    revision: str

    def allows(self, object: Ref, *inside: Ref) -> bool | None:
        """Whether an object is in the list. inside names everything that it lies in, also the outer
        containers. None: only check can tell."""
        under, maybe, refused = (any(x in inside for x in refs) for refs in (self.under, self.under_conditional, self.except_))
        if object.id in self.ids:
            return None if refused or maybe else True  # perhaps Wardreeve did not know that it lies there
        if object.id in self.conditional_ids or not self.complete:
            return None
        if refused or object in self.except_:
            return None if under or maybe else False  # what it lies in disagrees
        return None if maybe or self.all_conditional else self.all or under


def _objects(o: Any) -> Objects:
    refs = {k: [Ref(r["type"], r["id"]) for r in o.get(k) or []] for k in ("under", "under_conditional", "except")}
    return Objects(o["all"], o["all_conditional"], o["ids"] or [], o["conditional_ids"] or [], refs["under"], refs["under_conditional"], refs["except"], o["complete"], o["revision"])


@dataclass(frozen=True)
class Subject:
    """A user, a group's members (type group, relation member), or another object."""

    type: str
    id: str
    relation: str | None = None


@dataclass(frozen=True)
class Tuple:
    """A subject has a relation to an object."""

    object: Ref
    relation: str
    subject: Subject
    expires_at: str | None = None


@dataclass(frozen=True)
class Login:
    """A sign-in on its way. Keep it for this one browser, on the server or in an encrypted cookie, and
    give it to finish. Whoever can change it can sign a person in to someone else's account."""

    state: str = field(repr=False)
    nonce: str = field(repr=False)
    verifier: str = field(repr=False)
    redirect: str
    strong: bool = False
    after: int = 0


@dataclass(frozen=True)
class Identity:
    """The person who signed in. subject is the only stable name."""

    subject: str
    session: str
    username: str
    name: str
    email: str
    email_verified: bool
    groups: list[str]
    roles: list[str]
    claims: dict[str, Any] = field(repr=False)


def _lean(v: Any) -> Any:
    """Turns dataclasses into JSON without what is not set."""
    if hasattr(v, "__dataclass_fields__"):
        return {k: _lean(getattr(v, k)) for k in v.__dataclass_fields__ if getattr(v, k) is not None}
    if isinstance(v, Mapping):
        return {k: _lean(x) for k, x in v.items()}
    if isinstance(v, Iterable) and not isinstance(v, (str, bytes)):
        return [_lean(x) for x in v]
    return v


def _decision(body: Mapping[str, Any]) -> Decision:
    if not isinstance(body, dict) or not isinstance(body.get("allowed"), bool):
        raise ValueError("wardreeve: the answer has no verdict")
    known: dict[str, Any] = {"result": "", "reason": ""} | {k: v for k, v in body.items() if k in Decision.__dataclass_fields__ and v is not None}
    for k in ("required", "obligations"):
        known[k] = [Obligation(o["kind"], o.get("args") or []) for o in known.get(k, [])]
    return Decision(**known)


def _object(text: str) -> dict[str, Any]:
    try:
        v = json.loads(text)
    except ValueError:
        return {}
    return v if isinstance(v, dict) else {}


def _address(s: str) -> str:
    u = urlsplit(s)
    if not u.hostname or (u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1"))):
        raise ValueError(f"wardreeve: {s!r} is not an https address")
    return s.rstrip("/")


class Client:
    """Make one and keep it. issuer is the address of the tenant, as in its tokens."""

    def __init__(
        self,
        issuer: str,
        *,
        client_id: str = "",
        client_secret: str = "",
        api_token: str = "",  # agt_..., for scripts, instead of a client
        scopes: Iterable[str] = ("authz.check", "authz.write"),  # for the client's own tokens
        audience: str = "",  # what tokens for this application must name; needed by verify
        agent: str = "",  # address of an agent beside the application, such as http://127.0.0.1:8181: check and check_all ask it
        agent_token: str = "",
        timeout: float = 10,
        attempts: int = 3,  # for requests that are safe to repeat
        request_id: Callable[[], str] | None = None,  # the ID of the request that the application is answering: goes along, and into the server's log. Use a ContextVar
        observe: Callable[[Exchange], None] | None = None,  # hears of every request to the API, for logs, metrics and traces
    ) -> None:
        self.issuer = _address(issuer)
        self.audience = audience
        self._agent = _address(agent) if agent else ""
        self._agent_token, self._api_token = agent_token, api_token
        self._id, self._secret, self._scopes = client_id, client_secret, " ".join(scopes)
        self._attempts, self._request_id, self._observe = attempts, request_id, observe
        # http is only this machine: what goes there goes through no proxy. And no cookie of one person goes along with another.
        self._http = httpx.Client(timeout=timeout, follow_redirects=False, mounts={"http://": None}, cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[])))
        self._lock = threading.Lock()
        self._token, self._until = "", 0.0
        self._in_vain: tuple[float, Exception] = (float("-inf"), ValueError())  # when the server last gave no token, and why
        self._keys_lock = threading.Lock()
        self._keys_in_vain: tuple[float, Exception] = self._in_vain
        self._keys: dict[str, jwt.PyJWK] = {}
        self._keys_at = self._keys_tried = float("-inf")

    def close(self) -> None:
        self._http.close()

    # ---------------------------------------------------------------- decisions

    def check(self, question: Question) -> Decision:
        return self.check_all([question])[0]

    def check_all(self, questions: Iterable[Question], min_revision: str | None = None) -> list[Decision]:
        """Up to 200 questions, answered from the same state. With a revision that a change returned,
        older data refuses."""
        qs = _lean(list(questions))
        body = {"requests": qs, **({"min_revision": min_revision} if min_revision else {})}
        out, _ = self._send(True, "POST", "/api/v1/check", body, self._agent, self._agent_token if self._agent else None)
        ds = out.get("decisions") if isinstance(out, dict) else None
        if not isinstance(ds, list) or len(ds) != len(qs):
            raise ValueError("wardreeve: the server did not answer every question")
        return [_decision(d) for d in ds]

    def list_objects(self, question: Question) -> Objects:
        """Which objects of a type may somebody act on? The ID in the resource is ignored."""
        o, _ = self._send(True, "POST", "/api/v1/list-objects", _lean(question))
        return _objects(o)

    def write(self, app: str, add: Iterable[Tuple] = (), remove: Iterable[Tuple] = ()) -> str:
        """Adds and removes relationships in one step and returns the revision, for check_all. Writing
        the same again changes nothing."""
        return self._send(True, "POST", f"/api/v1/applications/{quote(app, safe='')}/relations", {"add": _lean(add), "remove": _lean(remove)})[1]

    def forget(self, app: str, type: str, id: str) -> None:
        """Removes every relationship of a deleted object. The type is without the application's name."""
        self.do("DELETE", "/api/v1/applications/" + "/".join(quote(x, safe="") for x in (app, "objects", type, id)))

    def name(self, app: str, type: str, names: Mapping[str, str]) -> None:
        """Says what objects of a type are called, by their IDs, so that whoever manages access finds and
        recognizes them: at most 1000 at a time. An empty name forgets it. The type is without the
        application's name."""
        self.do("PUT", f"/api/v1/applications/{quote(app, safe='')}/objects", {"objects": [{"type": type, "id": i, "name": n} for i, n in names.items()]})

    def do(self, method: str, path: str, body: Any = None) -> tuple[Any, str]:
        """Any request of the API, described in its OpenAPI document: returns the answer and the
        revision. POST and PATCH are not repeated."""
        return self._send(method.upper() not in ("POST", "PATCH"), method, path, body)

    def sign_in(self, browser: Browser) -> SignIn:
        """The sign-in on the application's own pages, for one browser."""
        return SignIn(self, browser, self._person)

    def account(self, token: str, browser: Browser | None = None) -> Account:
        """The account of the person whose access token this is, for the application's own account pages."""
        if not token:
            raise ValueError("wardreeve: an account needs the person's access token")
        browser = browser or Browser()
        extra = {k: v for k, v in (("X-Browser-IP", browser.ip), ("X-Browser-Agent", browser.user_agent), ("Accept-Language", browser.languages)) if v}
        return Account(browser, lambda method, path, body: self._send(method.upper() not in ("POST", "PATCH"), method, path, body, by=token, extra=extra)[0])

    # ---------------------------------------------------------------- transport

    def _send(self, again: bool, method: str, path: str, body: Any = None, agent: str = "", by: str | None = None, extra: Mapping[str, str] | None = None) -> tuple[Any, str]:
        if _dots.search(path):
            raise ValueError(f"wardreeve: {path.rpartition('/')[2]!r} is not an ID")
        renewed, n = False, 0
        while True:
            n += 1
            token = self._access() if by is None else by
            wait = ""
            failure: Exception
            headers = {**(extra or {}), **({"Authorization": f"Bearer {token}"} if token else {})}  # an agent may want none
            if self._request_id and (caller := self._request_id()):
                headers["X-Request-Id"] = caller
            start = time.monotonic()
            try:
                r = self._http.request(method, (agent or self.issuer) + path, headers=headers, **({} if body is None else {"json": body}))
            except httpx.TransportError as e:
                failure = e
                if self._observe:
                    self._observe(Exchange(method, path, n, 0, "", time.monotonic() - start, e))
            else:
                answered = r.headers.get("X-Request-Id", "")
                if self._observe:
                    self._observe(Exchange(method, path, n, r.status_code, answered, time.monotonic() - start))
                if r.status_code < 300:
                    return (r.json() if r.content else None), r.headers.get("X-Authz-Revision", "")
                failure, wait = WardreeveError(r.status_code, _object(r.text), answered), r.headers.get("Retry-After", "")
                if r.status_code == 401 and not (renewed or by is not None or self._api_token):
                    renewed = True  # revoked or expired early: one more try
                    with self._lock:
                        if self._token == token:
                            self._until = 0
                    continue
                if r.status_code not in _PASSING:
                    raise failure
            if not again or n >= self._attempts:
                raise failure
            time.sleep(int(wait) if wait.isdigit() and int(wait) <= 30 else _pause(n))

    def _access(self) -> str:
        if self._api_token:
            return self._api_token
        began, n = time.monotonic(), 0
        with self._lock:
            if self._in_vain[0] > began:  # asked and failed while this thread waited: the same again would take as long
                raise self._in_vain[1]
            while time.monotonic() >= self._until:
                n += 1
                try:
                    t = self.grant({"grant_type": "client_credentials", "scope": self._scopes, "resource": self.issuer + "/api"})
                    self._token, self._until = t["access_token"], time.monotonic() + t["expires_in"] - min(t["expires_in"] / 5, 30)
                except (httpx.TransportError, OAuthError, WardreeveError) as e:
                    passing = e.code == "temporarily_unavailable" if isinstance(e, OAuthError) else isinstance(e, httpx.TransportError) or e.status in _PASSING
                    if n >= self._attempts or not passing:
                        self._in_vain = time.monotonic(), e
                        raise
                    time.sleep(_pause(n))
            return self._token

    def grant(self, form: Mapping[str, str]) -> dict[str, Any]:
        """Asks the token endpoint, for example with grant_type refresh_token."""
        if self._secret:  # RFC 6749 §2.3.1
            basic = base64.b64encode(f"{quote_plus(self._id)}:{quote_plus(self._secret)}".encode()).decode()
            r = self._http.post(self.issuer + "/oauth/token", data=dict(form), headers={"Authorization": "Basic " + basic})
        else:
            r = self._http.post(self.issuer + "/oauth/token", data={**form, "client_id": self._id})
        body = _object(r.text)
        if r.status_code != 200 or not isinstance(body.get("access_token"), str):
            if "error" in body:
                raise OAuthError(str(body["error"]), str(body.get("error_description", "")))
            raise WardreeveError(r.status_code, {"detail": "the token endpoint gave no token"})
        return body

    # ---------------------------------------------------------------- tokens

    def _key(self, kid: str) -> jwt.PyJWK | None:
        """Finds a key. A withdrawn key stops working after ten minutes; an unknown ID fetches the keys
        again, at most every 30 seconds, so that invented IDs cannot keep the application busy."""
        began = time.monotonic()
        key = self._keys.get(kid)
        if key and began - self._keys_at < 600:  # needs no answer, so it does not wait for one
            return key
        with self._keys_lock:
            now = time.monotonic()
            key = self._keys.get(kid)
            if self._keys_in_vain[0] > began and not (key and now - self._keys_at < 3600):  # failed while this thread waited
                raise self._keys_in_vain[1]
            if (key and now - self._keys_at < 600) or (self._keys and now - self._keys_tried < 30):
                if key and now - self._keys_at > 3600:
                    raise httpx.ConnectError("the signing keys could not be fetched for an hour")
                return key
            self._keys_tried = now
            try:
                r = self._http.get(self.issuer + "/oauth/jwks").raise_for_status()
                self._keys, self._keys_at = {k["kid"]: jwt.PyJWK(k) for k in r.json()["keys"]}, now
            except httpx.HTTPError as e:
                self._keys_in_vain = time.monotonic(), e
                if key and now - self._keys_at < 3600:  # the server is away: the known keys do for a while
                    return key
                raise
            return self._keys.get(kid)

    def _open(self, token: str, typ: str, audience: str) -> dict[str, Any]:
        try:
            head = jwt.get_unverified_header(token)
            if str(head.get("typ", "")).lower().removeprefix("application/") != typ or "crit" in head:
                raise TokenError
            key = self._key(str(head.get("kid", "")))
            if not key or key.algorithm_name not in ("ES256", "RS256", "EdDSA"):
                raise TokenError
            c: dict[str, Any] = jwt.decode(token, key.key, algorithms=[key.algorithm_name], issuer=self.issuer, audience=audience, leeway=_SKEW, options={"require": ["exp", "iat", "iss", "aud"], "strict_aud": True})
        except jwt.PyJWTError:
            raise TokenError from None
        return c

    def verify(self, token: str) -> dict[str, Any]:
        """Checks an access token (RFC 9068) without asking the server, and returns its claims; sub is
        the only stable name. It stays good until it expires, five minutes by default, even if the
        session has ended since; check knows at once. Tokens bound to a key or certificate are refused,
        because this method cannot see the proof. Raises TokenError if the token is not good, and other
        errors if that cannot be found out."""
        if not self.audience:
            raise ValueError("wardreeve: audience is needed to verify tokens")
        c = self._open(token, "at+jwt", self.audience)
        if not c.get("sub") or "cnf" in c:
            raise TokenError
        return c

    def signed_out(self, token: str) -> tuple[str, str]:
        """Reads the message of a back-channel logout (the form field logout_token). Returns the session
        to end and its subject; without a session, end all of the subject's."""
        c = self._open(token, "logout+jwt", self._id)
        if "http://schemas.openid.net/event/backchannel-logout" not in (c.get("events") or {}) or "nonce" in c or not (c.get("sid") or c.get("sub")):
            raise TokenError
        return c.get("sid", ""), c.get("sub", "")

    # ---------------------------------------------------------------- sign-in

    def begin(self, redirect: str, *, scope: str = "openid profile email", strong: bool = False, fresh: bool = False, max_age: int = 0, silent: bool = False, hint: str = "", create: bool = False, language: str = "") -> tuple[str, Login]:
        """Returns the address to send the browser to, and what to keep until it comes back. redirect is
        the application's address for the answer, as registered. strong asks for two factors, fresh for a
        new sign-in, max_age for one within so many seconds; silent fails with login_required instead of
        showing a page; hint fills in a username or email address; create shows the registration
        first, if the tenant allows it; language is that of the pages, such as "fr", unless the person
        chose one themselves."""
        after = int(time.time()) if fresh else int(time.time()) - max_age if max_age else 0
        login = Login(secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(32), redirect, strong, after)
        q = {"response_type": "code", "client_id": self._id, "redirect_uri": redirect, "scope": scope, "state": login.state, "nonce": login.nonce, "code_challenge": challenge(login.verifier), "code_challenge_method": "S256"}
        q |= {"acr_values": "aal2"} if strong else {}
        q |= {"prompt": "none"} if silent else {"prompt": "create"} if create else {"prompt": "login"} if fresh else {}
        q |= {"max_age": str(max_age)} if max_age and not fresh else {}
        q |= {"login_hint": hint} if hint else {}
        q |= {"ui_locales": language} if language else {}
        return f"{self.issuer}/oauth/authorize?{urlencode(q)}", login

    def finish(self, login: Login, query: str | Mapping[str, str]) -> tuple[Identity, dict[str, Any]]:
        """Takes the query that the browser brought back and returns the person and the tokens. An error
        means that nobody is signed in."""
        q = dict(parse_qsl(query)) if isinstance(query, str) else query
        if not login.state or not hmac.compare_digest(login.state.encode(), q.get("state", "").encode()):
            raise ValueError("wardreeve: the answer does not belong to this sign-in")
        if q.get("iss") != self.issuer:
            raise ValueError("wardreeve: the answer comes from another server")
        if "error" in q:
            raise OAuthError(q["error"], q.get("error_description", ""))
        tokens = self.grant({"grant_type": "authorization_code", "code": q.get("code", ""), "redirect_uri": login.redirect, "code_verifier": login.verifier})
        return self._person(tokens, login.nonce, login.strong, login.after), tokens

    def _person(self, tokens: dict[str, Any], nonce: str, strong: bool, after: int) -> Identity:
        c = self._open(tokens.get("id_token", ""), "jwt", self._id)
        if not nonce or c.get("nonce") != nonce:
            raise ValueError("wardreeve: the ID token belongs to another sign-in")
        if strong and c.get("acr") != "aal2":
            raise ValueError("wardreeve: the person did not use two factors")
        if after and c.get("auth_time", 0) < after - _SKEW:
            raise ValueError("wardreeve: the person did not sign in again")
        r = self._http.get(self.issuer + "/oauth/userinfo", headers={"Authorization": "Bearer " + tokens["access_token"]})
        info = _object(r.text) if r.status_code == 200 else {}
        if not c.get("sub") or info.get("sub") != c["sub"]:  # OpenID Connect Core §5.3.2
            raise ValueError("wardreeve: the user information cannot be had")
        c |= info
        return Identity(c["sub"], c.get("sid", ""), c.get("preferred_username", ""), c.get("name", ""), c.get("email", ""), c.get("email_verified", False), c.get("groups") or [], c.get("roles") or [], c)

    def sign_out_url(self, back: str, id_token: str = "") -> str:
        """The address that ends the person's session and then leads back. With the ID token of the sign-in,
        Wardreeve does not ask again whether they want that."""
        q = {"client_id": self._id, "post_logout_redirect_uri": back} | ({"id_token_hint": id_token} if id_token else {})
        return f"{self.issuer}/oauth/logout?{urlencode(q)}"

    def describe(self, scopes: Iterable[str] = ()) -> tuple[str, dict[str, Any]]:
        """What an API says about itself, so that programs which know only its address, such as assistants that
        use an MCP server, find the way to sign in (RFC 9728): the address, and the description to serve there as
        JSON, to everybody. The audience must be the https address of the API, exactly as its users write it.
        scopes are what they may ask for."""
        u = urlsplit(self.audience)
        if u.scheme not in ("http", "https") or not u.netloc or u.fragment:
            raise ValueError(f"wardreeve: the audience {self.audience!r} is not the address of an API")
        said: dict[str, Any] = {"resource": self.audience, "authorization_servers": [self.issuer], "bearer_methods_supported": ["header"]}
        if wanted := list(scopes):
            said["scopes_supported"] = wanted
        return f"{u.scheme}://{u.netloc}/.well-known/oauth-protected-resource{u.path.removesuffix('/')}{'?' + u.query if u.query else ''}", said

    def account_url(self) -> str:
        """Wardreeve's own page where people manage passkeys, password, second factors and sessions, for
        applications without one; see account. It leads back to the home page that is registered for the client
        (client_uri)."""
        return f"{self.issuer}/account/?{urlencode({'from': self._id})}"
