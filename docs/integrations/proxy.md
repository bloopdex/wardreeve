# A program that knows no sign-in

A wiki, a dashboard, an old application without accounts: put a proxy in front that asks Wardreeve who somebody is. The program behind it learns the name from a header. [oauth2-proxy](https://oauth2-proxy.github.io/oauth2-proxy/) does this and is maintained by others;
Wardreeve has no such proxy of its own ([why](#why-not-built-in)). If the program can speak OpenID Connect or SAML itself, use that instead.

Tested with oauth2-proxy 7.15.6 and the settings below (`TestSignInProxy`): a stranger, also one who sends the headers, and a person without a role stay outside; a person with one comes in.

## 1. Register

```sh
wardreeve app create wiki
wardreeve client create wiki "Wiki" --return-to https://wiki.example.com/oauth2/callback
```

In the console, under the application's *Settings*, turn on *Only people with a role in it may sign in*, and give the role *app_user* to those who may, or to a group.

## 2. Run the proxy

The settings that stay the same are in [`deploy/oauth2-proxy.cfg`](../../deploy/oauth2-proxy.cfg):

```ini deploy/oauth2-proxy.cfg
provider = "oidc"
scope = "openid email groups"
code_challenge_method = "S256"
insecure_oidc_skip_nonce = false
skip_provider_button = true
cookie_expire = "1h"            # after this the browser asks Wardreeve again, unseen as long as its session lasts
pass_user_headers = true        # X-Forwarded-User (the lasting ID), -Email, -Groups, -Preferred-Username
```

The rest comes from the environment:

```sh
export OAUTH2_PROXY_OIDC_ISSUER_URL=https://id.example.com/t/acme
export OAUTH2_PROXY_CLIENT_ID=…  OAUTH2_PROXY_CLIENT_SECRET=…
export OAUTH2_PROXY_COOKIE_SECRET=$(openssl rand -hex 16)
export OAUTH2_PROXY_REDIRECT_URL=https://wiki.example.com/oauth2/callback
export OAUTH2_PROXY_UPSTREAMS=http://127.0.0.1:3000 OAUTH2_PROXY_HTTP_ADDRESS=127.0.0.1:4180
oauth2-proxy --config oauth2-proxy.cfg
```

with your web server, which holds the certificate, in front. People need an email address that is confirmed; oauth2-proxy refuses others.

## 3. Keep it closed

- **Nobody may reach the program except through the proxy.** It believes the headers. Let it listen only on `127.0.0.1` or in a network of its own.
- **Leave no path open.** The critical holes of such proxies in 2025 and 2026 were nearly all in rules that let some paths through (`skip_auth_routes`), because the proxy and the program read an address differently. Update soon when a [new version](https://github.com/oauth2-proxy/oauth2-proxy/releases) comes.
- Whoever loses access stays in for up to `cookie_expire`. Shorten it if an hour is too long; the proxy does not hear of a sign-out.
- The proxy decides who comes in, not what they may do there. For that the program has to [ask](README.md#5-ask).

## Why not built in

Every product that has one of its own had to correct ways around it, such as authentik in November 2026 ([1](https://github.com/goauthentik/authentik/security/advisories), CVE-2026-160086). It would be a second door that has to understand addresses exactly as nginx, Traefik, Caddy and the program behind them do. Somebody else already does that work and nothing else.
