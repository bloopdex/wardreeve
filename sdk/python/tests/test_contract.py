"""The cases that every client library must pass. Run: go run ./sdk/contract sdk/python python -m unittest discover tests"""

import os
import threading
import time
import unittest
import unittest.mock

import httpx

from wardreeve_client import Browser, Client, Login, OAuthError, Question, Ref, Resource, TokenError, WardreeveError, WebhookError, _decision, _objects, confirm, webhook

BASE = os.environ["WARDREEVE_CONTRACT"]
CASES = httpx.get(BASE + "/cases").json()


def connect(issuer, agent="", observe=None):
    c = Client(issuer, client_id=CASES["client_id"], client_secret=CASES["client_secret"], audience=CASES["audience"], agent=agent, agent_token="agent-token", request_id=lambda: "caller-1", observe=observe)
    unittest.addModuleCleanup(c.close)
    return c


class Contract(unittest.TestCase):
    def test_verify(self):
        for x in CASES["verify"]:
            with self.subTest(x["name"]):
                if x["ok"]:
                    self.assertEqual(connect(x["issuer"]).verify(x["token"])["sub"], x["subject"])
                    continue
                with self.assertRaises(Exception) as e:
                    connect(x["issuer"]).verify(x["token"])
                self.assertEqual(isinstance(e.exception, TokenError), not x["unavailable"], e.exception)

    def test_signed_out(self):
        for x in CASES["signed_out"]:
            with self.subTest(x["name"]):
                if x["ok"]:
                    self.assertEqual(connect(x["issuer"]).signed_out(x["token"]), (x["session"], x["subject"]))
                else:
                    self.assertRaises(TokenError, connect(x["issuer"]).signed_out, x["token"])

    def test_finish(self):
        for x in CASES["finish"]:
            with self.subTest(x["name"]):
                if x["ok"]:
                    who, tokens = connect(x["issuer"]).finish(Login(**x["login"]), x["query"])
                    self.assertEqual((who.username, who.name, who.groups), ("ulf", "Ulf Ü", ["staff"]))
                    self.assertTrue(tokens["access_token"])
                    continue
                with self.assertRaises((ValueError, OAuthError, TokenError)) as e:
                    connect(x["issuer"]).finish(Login(**x["login"]), x["query"])
                self.assertEqual(getattr(e.exception, "code", ""), x["code"])

    def test_own_pages(self):
        browser = Browser("198.51.100.7", "Test Browser", languages="ja")
        for x in CASES["own"]:
            with self.subTest(x["name"]):
                c = connect(x["issuer"])
                at = c.sign_in(browser).begin(strong=x["strong"])
                self.assertEqual((at.step, at.methods, at.providers[0].provider, at.identity), ("identify", ["password", "provider"], "okta", None))
                if x["ok"]:
                    done = c.sign_in(browser).answer(at.attempt, "password", login="ulf", password=x["password"])
                    self.assertEqual((done.step, done.attempt, done.identity.name), ("done", None, "Ulf Ü"))
                    self.assertEqual(c.account(done.tokens["access_token"], browser).get()["user"]["username"], "ulf")
                    continue
                with self.assertRaises((ValueError, WardreeveError)) as e:
                    c.sign_in(browser).answer(at.attempt, "password", login="ulf", password=x["password"])
                self.assertEqual(getattr(e.exception, "code", ""), x["code"])

    def test_webhooks(self):
        for x in CASES["webhooks"]:
            with self.subTest(x["name"]):
                body, headers = x["body"].encode(), httpx.Headers(x["headers"])
                if x["ok"]:
                    e = webhook(x["secret"], headers, body)
                    self.assertEqual((e["id"], e["type"], e["data"]["name"]), ("e1", "user.created", "Ulf Ü 日本"))
                else:
                    self.assertRaises(ValueError if x["secret"] == "whsec_" else WebhookError, webhook, x["secret"], headers, body)

    def test_visible(self):
        for x in CASES["visible"]:
            with self.subTest(x["name"]):
                d = _decision(x["decision"])
                if x["ok"]:
                    self.assertEqual(d.visible(x["record"]), x["want"])
                else:
                    self.assertRaises(ValueError, d.visible, x["record"])

    def test_lists(self):
        for x in CASES["lists"]:
            with self.subTest(x["name"]):
                inside = [Ref(**r) for r in x["inside"] or []]
                self.assertIs(_objects(x["list"]).allows(Ref(**x["object"]), *inside), {"yes": True, "no": False, "ask": None}[x["want"]])

    def test_confirm(self):
        self.assertEqual(confirm(ValueError()), (False, False))
        for kind, strong in (("require_aal", True), ("reauthenticate", False)):
            self.assertEqual(confirm(WardreeveError(403, {"code": "step_up_required", "required": [{"kind": kind, "args": ["2"]}]})), (True, strong))

    def test_calls(self):
        q = Question("read", Resource("docs.document", "1"), principal="p")
        do = {
            "check": lambda c: self.assertTrue(all(d.allowed for d in c.check_all([q, q]))),
            "post": lambda c: c.do("POST", "/api/v1/things", {}),
            "name": lambda c: c.name("docs", "document", {"1": "Budget"}),
            "delete": lambda c: c.do("DELETE", "/api/v1/things/1"),
        }
        for x in CASES["calls"]:
            with self.subTest(x["name"]):
                heard = []
                c = connect(x["issuer"], x["agent"], heard.append)
                if x["ok"]:
                    do[x["do"]](c)
                else:
                    with self.assertRaises((WardreeveError, ValueError)) as e:
                        do[x["do"]](c)
                    self.assertEqual(getattr(e.exception, "status", 0), x["status"])
                    if x["status"]:
                        self.assertEqual(e.exception.request_id, heard[-1].request_id)
                        self.assertTrue(e.exception.request_id)
                    if x["code"]:
                        self.assertEqual(e.exception.code, x["code"])
                self.assertEqual(httpx.get(x["issuer"] + "/count").text, str(x["requests"]))
                self.assertEqual([h.attempt for h in heard], list(range(1, x["events"] + 1)))

    def test_addresses(self):
        for bad in ("", "id.example.com", "http://id.example.com/t/a", "ftp://localhost"):
            self.assertRaises(ValueError, Client, bad)
        self.assertRaises(ValueError, Client, "https://id.example.com/t/a", agent="http://agent:8181")
        c = Client("https://id.example.com/t/a", api_token="agt_x")
        for id in (".", ".."):  # would be the address above: your sessions, or you
            self.assertRaises(ValueError, c.account("t").end_session, id)
        self.assertRaises(ValueError, c.account, "")
        self.assertRaises(ValueError, c.do, "DELETE", "/api/v1/me/sessions/%2E%2e?x")

    def test_this_machine_needs_no_proxy(self):
        with unittest.mock.patch.dict("os.environ", {"HTTP_PROXY": "http://proxy.test:1", "HTTPS_PROXY": "http://proxy.test:1", "ALL_PROXY": "http://proxy.test:1"}):
            h = Client("https://id.example.com/t/a")._http
        self.assertIs(h._transport_for_url(httpx.URL("http://127.0.0.1:8181/")), h._transport)
        self.assertIsNot(h._transport_for_url(httpx.URL("https://id.example.com/")), h._transport)

    def test_silent_server(self):
        """It keeps nobody waiting longer than one question takes, and nobody who needs no answer."""
        asked = []

        def silent(r):
            asked.append(r.url.path)
            time.sleep(0.5)
            raise httpx.ReadTimeout("", request=r)

        c = Client("https://id.example.com/t/a", client_id="x", client_secret="y", attempts=1)
        c._http = httpx.Client(transport=httpx.MockTransport(silent))
        c._keys, c._keys_at = {"one": 1}, time.monotonic()
        began, took = time.monotonic(), []

        def run(what):
            self.assertRaises(httpx.ReadTimeout, what)
            took.append(time.monotonic() - began)

        threads = [threading.Thread(target=run, args=(what,)) for what in (lambda: c.do("GET", "/api/v1/me"), lambda: c._key("invented")) for _ in range(5)]
        for t in threads:
            t.start()
        time.sleep(0.1)
        self.assertEqual(c._key("one"), 1)
        self.assertLess(time.monotonic() - began, 0.4)
        for t in threads:
            t.join()
        self.assertEqual(len(took), 10)
        self.assertLess(max(took), 1)
        self.assertEqual(sorted(asked), ["/t/a/oauth/jwks", "/t/a/oauth/token"])

    def test_a_change_is_not_repeated(self):
        asked = []
        c = Client("https://id.example.com/t/a", api_token="agt_x")
        c._http = httpx.Client(transport=httpx.MockTransport(lambda r: asked.append(r.method) or httpx.Response(503, json={"required": [{"kind": "x", "later": 1}]})))
        self.assertRaises(WardreeveError, c.do, "post", "/api/v1/things", {})
        self.assertRaises(WardreeveError, c.do, "patch", "/api/v1/things/1", {})
        self.assertEqual(asked, ["POST", "PATCH"])

    def test_begin(self):
        url, login = connect("https://id.example.com/t/a").begin("https://app.test/callback", strong=True)
        u = httpx.URL(url)
        self.assertEqual(u.path, "/t/a/oauth/authorize")
        self.assertEqual([u.params[k] for k in ("state", "nonce", "code_challenge_method", "acr_values")], [login.state, login.nonce, "S256", "aal2"])
        self.assertNotEqual(u.params["code_challenge"], login.verifier)
        c = connect("https://id.example.com/t/a")
        self.assertIn("prompt=create", c.begin("https://app.test/callback", create=True)[0])
        self.assertIn("ui_locales=fr", c.begin("https://app.test/", language="fr")[0])
        self.assertIn("id_token_hint=x.y", c.sign_out_url("https://app.test/", "x.y"))
        self.assertRegex(c.account_url(), "^https://id.example.com/t/a/account/[?]from=.+$")

    def test_describe(self):
        def at(audience):
            c = Client("https://id.example.com/t/a", client_id="x", audience=audience)
            self.addCleanup(c.close)
            return c.describe(["tools.use"])

        self.assertEqual(at("https://tools.example.com/mcp"), ("https://tools.example.com/.well-known/oauth-protected-resource/mcp",
            {"resource": "https://tools.example.com/mcp", "authorization_servers": ["https://id.example.com/t/a"], "bearer_methods_supported": ["header"], "scopes_supported": ["tools.use"]}))
        self.assertRaises(ValueError, at, "app:docs")


if __name__ == "__main__":
    unittest.main()
