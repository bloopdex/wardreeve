"""Sign-in and account on the application's own pages."""

from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

if TYPE_CHECKING:
    from . import Client, Identity


def challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


@dataclass(frozen=True)
class Browser:
    """What the application knows about the browser that it serves. Limits, risk rules, mails and the audit
    log go by it."""

    ip: str = ""
    user_agent: str = ""
    device: str = ""  # a random value of at least 20 characters that the application keeps in a cookie of this browser
    languages: str = ""  # its header Accept-Language, or the language of the application's pages: reasons and mails come in it

    def _json(self) -> dict[str, str]:
        return {k: v for k, v in vars(self).items() if v and k != "languages"}


@dataclass(frozen=True)
class Attempt:
    """A sign-in on the application's own pages. Keep it on the server, or in an encrypted cookie, for this
    one browser."""

    flow: str
    nonce: str = field(default="", repr=False)
    verifier: str = field(default="", repr=False)
    strong: bool = False


@dataclass(frozen=True)
class Provider:
    """An account elsewhere that people can sign in with."""

    id: str
    slug: str
    name: str
    provider: str = ""
    """Whose sign it is, for an icon: google, github, microsoft, okta, oidc for any other …"""

    @staticmethod
    def _of(v: dict[str, Any]) -> Provider:
        return Provider(v["id"], v["slug"], v["name"], v.get("provider", ""))


@dataclass(frozen=True)
class Stage:
    """Where such a sign-in stands, for the application's page to show."""

    step: str  # identify, second, confirm_email, password, enroll, blocked, done or linked
    methods: list[str]  # what answer takes now: password, passkey, email, provider, totp, sms, recovery, new_password, enroll_passkey, enroll_totp
    attempt: Attempt | None = None  # None when it is over
    kind: str = ""  # login, invite or recover
    username: str = ""  # once it is known who it is
    name: str = ""
    providers: list[Provider] = field(default_factory=list)
    sign_up: bool = False  # people can register themselves
    min_password: int = 0
    recovery_codes: list[str] = field(default_factory=list, repr=False)  # of a new second factor: show them once
    identity: Identity | None = None  # when it is done
    tokens: dict[str, Any] | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Opened:
    """What became of a link from a mail."""

    purpose: str  # invite, recover, signup or verify
    done: str = ""  # what happened, for the person
    stage: Stage | None = None  # how it goes on, if it does


class SignIn:
    """Signs people in, registers them and gets them back in on the application's own pages. All of this
    happens on the application's server; the browser sees only what the application shows. The client needs
    the scope login, in its registration and in Client(scopes=...).

        at = wardreeve.sign_in(browser).begin(scope="openid profile email account account.manage")
        # keep at.attempt for this browser, show at.methods, and with what the person gave:
        at = wardreeve.sign_in(browser).answer(at.attempt, "password", login=login, password=password)
        if at.identity: ...  # signed in; otherwise show at.step, such as "second"

    A WardreeveError has the code "wrong" if the answer was, "too_many_attempts" after too many, and "login_expired"
    if the person has to begin again."""

    def __init__(self, client: Client, browser: Browser, person: Callable[[dict[str, Any], str, bool, int], Identity]) -> None:
        self._client, self._browser, self._person = client, browser, person

    def _post(self, path: str, body: Mapping[str, Any]) -> Any:
        extra = {"Accept-Language": self._browser.languages} if self._browser.languages else None
        return self._client._send(False, "POST", "/api/v1/login" + path, {**body, "browser": self._browser._json()}, extra=extra)[0]

    @staticmethod
    def _wanted(scope: str, strong: bool, resource: str) -> tuple[Attempt, dict[str, Any]]:
        at = Attempt("", secrets.token_urlsafe(32), secrets.token_urlsafe(32), strong)
        body = {"scope": scope, "nonce": at.nonce, "code_challenge": challenge(at.verifier)}
        return at, body | ({"acr_values": "aal2"} if strong else {}) | ({"resource": resource} if resource else {})

    def _stage(self, at: Attempt, s: Mapping[str, Any]) -> Stage:
        user = s.get("user") or {}
        out = Stage(s["step"], s.get("methods") or [], None, s.get("kind", ""), user.get("username", ""), user.get("name", ""), [Provider._of(p) for p in s.get("providers") or []], s.get("sign_up", False), s.get("min_password", 0), s.get("recovery_codes") or [])
        if out.step == "linked":
            return out
        if out.step != "done":
            return replace(out, attempt=replace(at, flow=s.get("flow") or at.flow))
        tokens = self._client.grant({"grant_type": "authorization_code", "code": s.get("code", ""), "code_verifier": at.verifier})
        return replace(out, identity=self._person(tokens, at.nonce, at.strong, 0), tokens=tokens)

    def begin(self, *, scope: str = "openid profile email", strong: bool = False, resource: str = "", hint: str = "", access_token: str = "") -> Stage:
        """Begins. strong asks for two factors; hint is a username or email address. With the access token of
        somebody who is signed in they confirm that it is them, and their session goes on: see confirm."""
        at, body = self._wanted(scope, strong, resource)
        return self._stage(at, self._post("", body | ({"login_hint": hint} if hint else {}) | ({"access_token": access_token} if access_token else {})))

    def step(self, attempt: Attempt) -> Stage:
        """Where it stands, for a page that was loaded again."""
        return self._stage(attempt, self._post("/step", {"flow": attempt.flow}))

    def prepare(self, attempt: Attempt, method: str, *, login: str = "", provider: str = "", return_to: str = "") -> dict[str, Any]:
        """What a method needs first: options for a passkey (passkey, enroll_passkey), key, uri and qr for an
        authenticator app (enroll_totp), a code that goes out (email, sms), or location, the address of a
        provider to send the browser to. For provider give its slug, or a login to find the one of that domain
        (without one, location is absent), and return_to, a redirect address of the client."""
        out: dict[str, Any] = self._post("/prepare", {"flow": attempt.flow, "method": method, "login": login, "provider": provider, "return_to": return_to})
        return out

    def answer(self, attempt: Attempt, method: str, *, login: str = "", password: str = "", code: str = "", response: Any = None, name: str = "", query: Mapping[str, str] | None = None) -> Stage:
        """Answers the step with one of its methods. response is what the browser returned for a passkey, name is
        that of a new one, and query is what came from a provider to return_to."""
        body = {"login": login, "password": password, "code": code, "response": response, "name": name, "query": query and dict(query)}
        return self._stage(attempt, self._post("/answer", {"flow": attempt.flow, "method": method} | {k: v for k, v in body.items() if v}))

    def register(self, username: str, email: str, password: str, name: str = "") -> None:
        """Registers somebody. A link to finish it goes to their address; the answer is the same if they
        already have an account."""
        self._post("/register", {"username": username, "email": email, "name": name, "password": password})

    def recover(self, login: str) -> None:
        """Sends a recovery link, if there is such an account. The answer does not say."""
        self._post("/recover", {"login": login})

    def look(self, token: str) -> str:
        """What a link from a mail is for: invite, recover, signup or verify. Ask this when the page opens, and
        open the link after a click: mail scanners visit links too."""
        return str(self._post("/link", {"token": token})["purpose"])

    def open(self, token: str, *, scope: str = "openid profile email", strong: bool = False, resource: str = "") -> Opened:
        """Opens a link from a mail, once."""
        at, body = self._wanted(scope, strong, resource)
        r = self._post("/link", body | {"token": token, "open": True})
        return Opened(r["purpose"], r.get("done", ""), self._stage(at, r["login"]) if r.get("login") else None)

    def end(self, session: str) -> None:
        """Signs out: ends the session (Identity.session), here and in other applications."""
        self._post("/end", {"session": session})


def confirm(error: Exception) -> tuple[bool, bool]:
    """Whether the error of a change to an Account means that the person must first confirm that it is them, and
    whether with two factors: sign_in(browser).begin(access_token=..., strong=...), and then the change again."""
    needed = getattr(error, "code", "") == "step_up_required"
    return needed, needed and any(o.kind == "require_aal" for o in getattr(error, "required", []))


class Account:
    """Somebody's own account, for the application's own pages about it. Reading needs the scope account of the
    person's token, changing how they sign in account.manage and a sign-in within the last hour, with their
    second factor if they have one; see confirm. Answers are as the OpenAPI document describes them."""

    def __init__(self, browser: Browser, send: Callable[[str, str, Any], Any]) -> None:
        self._browser, self._send = browser, send

    def do(self, method: str, path: str, body: Any = None) -> Any:
        """Any other request of the API as this person."""
        return self._send(method, path, body)

    def _me(self, method: str, path: str = "", body: Any = None) -> Any:
        return self._send(method, "/api/v1/me" + path, body)

    def get(self) -> dict[str, Any]:
        """user, factors, min_password and session."""
        return dict(self._me("GET"))

    def rename(self, name: str) -> None:
        self._me("PATCH", "", {"name": name})

    def set_email(self, email: str) -> None:
        """Sends a link to a new address, which counts once the link was opened. Until then the old one stays."""
        self._me("PUT", "/email", {"email": email})

    def verify_email(self) -> None:
        """Sends that link again."""
        self._me("POST", "/email/verify", {})

    def set_password(self, password: str) -> None:
        """Ends all other sessions."""
        self._me("PUT", "/password", {"password": password})

    def remove_password(self) -> None:
        """A passkey must remain."""
        self._me("DELETE", "/password")

    def begin_passkey(self) -> dict[str, Any]:
        """Returns options, for the browser, and ceremony, for add_passkey."""
        return dict(self._me("POST", "/passkeys/options", {}))

    def add_passkey(self, ceremony: str, name: str, response: Any) -> list[str]:
        """The first second factor brings recovery codes, to be shown once."""
        return list((self._me("POST", "/passkeys", {"ceremony": ceremony, "name": name, "response": response}) or {}).get("recovery_codes") or [])

    def remove_passkey(self, id: str) -> None:
        self._me("DELETE", "/passkeys/" + quote(id, safe=""))

    def begin_totp(self) -> dict[str, str]:
        """The key for an authenticator app: key, uri, and qr, an image."""
        return dict(self._me("POST", "/totp", {}))

    def add_totp(self, name: str, code: str) -> list[str]:
        """Takes the app's first code. The first second factor brings recovery codes, to be shown once."""
        return list((self._me("POST", "/totp/confirm", {"name": name, "code": code}) or {}).get("recovery_codes") or [])

    def remove_totp(self, id: str) -> None:
        self._me("DELETE", "/totp/" + quote(id, safe=""))

    def new_recovery_codes(self) -> list[str]:
        return list(self._me("POST", "/recovery-codes", {})["recovery_codes"])

    def sessions(self) -> list[dict[str, Any]]:
        return list(self._me("GET", "/sessions")["items"])

    def end_session(self, id: str) -> None:
        self._me("DELETE", "/sessions/" + quote(id, safe=""))

    def end_other_sessions(self) -> None:
        """Ends every session and token but this one."""
        self._me("DELETE", "/sessions")

    def linked(self) -> list[dict[str, Any]]:
        """Accounts elsewhere that sign this person in."""
        return list(self._me("GET", "/identities")["items"])

    def providers(self) -> list[Provider]:
        """Providers that can be connected."""
        return [Provider._of(p) for p in self._me("GET", "/connections")["items"]]

    def link(self, provider: str, return_to: str) -> tuple[Attempt, str]:
        """Begins connecting an account elsewhere: keep the attempt, send the browser to the address, and give what
        comes back to SignIn.answer with the method provider."""
        r = self._me("POST", "/identities", {"provider": provider, "return_to": return_to, "browser": self._browser._json()})
        return Attempt(r["flow"]), r["location"]

    def unlink(self, connection: str) -> None:
        """Takes the connection_id of what linked returned."""
        self._me("DELETE", "/identities/" + quote(connection, safe=""))
