/**
 * Client for applications that use Wardreeve: it checks the access tokens that people bring, asks for
 * decisions, maintains relationships and signs people in.
 *
 *     const wardreeve = new Client('https://id.example.com/t/acme', { clientID, clientSecret, audience: 'https://docs.example.com' });
 *     const d = await wardreeve.check({ token, action: 'read', resource: { type: 'docs.document', id } });
 *     if (!d.allowed) ...   // an error is thrown, and is never a permit
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createRemoteJWKSet, errors, jwtVerify, type JWTPayload } from 'jose';

export interface Options {
  clientID?: string;
  clientSecret?: string;
  /** agt_..., for scripts, instead of a client */
  apiToken?: string;
  /** for the client's own tokens; default authz.check and authz.write */
  scopes?: string[];
  /** what tokens for this application must name; needed by verify */
  audience?: string;
  /** address of an agent beside the application, such as http://127.0.0.1:8181: check and checkAll ask it */
  agent?: string;
  agentToken?: string;
  /** milliseconds for one request; default 10000 */
  timeout?: number;
  /** for requests that are safe to repeat; default 3 */
  attempts?: number;
  /** the ID of the request that the application is answering: goes along, and into the server's log. Use an AsyncLocalStorage */
  requestID?: () => string | undefined;
  /** hears of every request to the API, for logs, metrics and traces */
  observe?: (exchange: Exchange) => void;
}
/** One request to the API and what came back. It holds no token and no body. */
export interface Exchange {
  method: string; path: string;
  /** 1 for the first */
  attempt: number;
  /** 0 without an answer */
  status: number;
  /** under which the server's log and audit log have it */
  requestID: string;
  milliseconds: number;
  /** of the connection */
  error?: unknown;
}

export interface Ref { type: string; id: string }
export interface Resource extends Ref { attributes?: Record<string, unknown>; parents?: Ref[] }
export interface Question {
  /** the person's access token: identity and sign-in are taken from it */
  token?: string;
  /** or the ID of a user or service */
  principal?: string;
  action: string;
  resource: Resource;
  context?: Record<string, unknown>;
  /** kinds of obligations this application carries out */
  supports?: string[];
  capability?: string;
  on_behalf_of?: string;
  explain?: boolean;
}
export interface Obligation { kind: string; args?: string[] }
/** Only `allowed` permits anything, together with its obligations. */
export interface Decision {
  allowed: boolean;
  result: 'allow' | 'deny' | 'indeterminate';
  reason: string;
  message?: string;
  /** what would turn a refusal into a permit */
  required?: Obligation[];
  /** what must be done with a permit */
  obligations?: Obligation[];
  revision?: string;
  policy_version?: number;
  explanation?: unknown;
}
/** A filter for the application's own query: all, or inside one of under, or one of ids; without except. Check the conditional ones one by one. */
export interface Objects {
  all: boolean; all_conditional: boolean; ids: string[] | null; conditional_ids: string[] | null;
  under: Ref[] | null; under_conditional: Ref[] | null; except: Ref[] | null; complete: boolean; revision: string;
}
export interface Tuple { object: Ref; relation: string; subject: Ref & { relation?: string }; expires_at?: string }
/** What an access token says. `sub` is the only stable name of the person or service. */
export interface Claims extends JWTPayload { iss: string; sub: string; aud: string; client_id: string; scope: string; exp: number; sid?: string; acr?: string; amr?: string[]; roles?: string[] }
export interface Tokens { access_token: string; token_type: string; expires_in: number; scope: string; refresh_token?: string; id_token?: string }
export interface Identity {
  iss: string; sub: string; sid?: string; auth_time: number; acr: 'aal1' | 'aal2'; amr?: string[];
  preferred_username?: string; name?: string; email?: string; email_verified?: boolean; phone_number?: string; groups?: string[]; roles?: string[];
}
export interface LoginOptions {
  /** the application's address for the answer, as registered */
  redirect: string;
  /** default "openid profile email" */
  scope?: string;
  /** with two factors */
  strong?: boolean;
  /** sign in again even if there is a session */
  fresh?: boolean;
  /** seconds: sign in again if the last time is longer ago */
  maxAge?: number;
  /** fail with login_required instead of showing a page */
  silent?: boolean;
  /** a username or email address to fill in */
  hint?: string;
  /** show the registration first, if the tenant allows it */
  create?: boolean;
}
/**
 * A sign-in on its way. Keep it for this one browser, on the server or in an encrypted cookie, and
 * give it to finish. Whoever can change it can sign a person in to someone else's account.
 */
export interface Login { state: string; nonce: string; verifier: string; redirect: string; strong?: boolean; after?: number }

/** A refusal by the server (RFC 9457). */
export class WardreeveError extends Error {
  status: number; code: string; required: Obligation[]; findings: unknown;
  /** under which the server's log has the request */
  requestID: string;
  constructor(status: number, body: { code?: string; detail?: string; required?: Obligation[]; findings?: unknown }, requestID = '') {
    super(`wardreeve: ${body.detail ?? 'the server answered with an error'} (${body.code ?? 'http'}, ${status})`);
    this.name = 'WardreeveError';
    this.status = status; this.code = body.code ?? 'http'; this.required = body.required ?? []; this.findings = body.findings; this.requestID = requestID;
  }
}
/** A refusal by the token or authorization endpoint. */
export class OAuthError extends Error {
  code: string;
  constructor(code: string, detail?: string) { super(`wardreeve: ${detail ?? ''} (${code})`); this.name = 'OAuthError'; this.code = code; }
}
/** A token is not good, for whatever reason. */
export class TokenError extends Error {
  constructor() { super('wardreeve: the token is not valid'); this.name = 'TokenError'; }
}

const skew = 30; // seconds that clocks may differ
const now = () => Math.floor(Date.now() / 1000);
const base64 = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const random = () => base64(crypto.getRandomValues(new Uint8Array(32)));
const object = (s: string): Record<string, unknown> | undefined => { try { const v = JSON.parse(s); return v && typeof v === 'object' ? v : undefined; } catch { return undefined; } };

function address(s: string): string {
  const u = new URL(s);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname))) throw new Error(`wardreeve: "${s}" is not an https address`);
  while (s.endsWith('/')) s = s.slice(0, -1);
  return s;
}

/** Make one and keep it. */
export class Client {
  readonly issuer: string;
  #o: Options;
  #agent: string | undefined;
  #token: { value: string; until: number } | undefined;
  #getting: Promise<string> | undefined;
  #keys: ReturnType<typeof createRemoteJWKSet>;

  /** @param issuer the address of the tenant, as in its tokens */
  constructor(issuer: string, options: Options) {
    this.issuer = address(issuer);
    this.#o = options;
    this.#agent = options.agent ? address(options.agent) : undefined;
    // A withdrawn key stops working after ten minutes; invented key IDs cause one request in 30 seconds.
    this.#keys = createRemoteJWKSet(new URL(this.issuer + '/oauth/jwks'), { cacheMaxAge: 600_000, cooldownDuration: 30_000, timeoutDuration: options.timeout ?? 10_000 });
  }

  // ---------------------------------------------------------------- decisions

  /** Every method with a signal ends when it does. */
  async check(question: Question, signal?: AbortSignal): Promise<Decision> { return (await this.checkAll([question], undefined, signal))[0]!; }

  /** Up to 200 questions, answered from the same state. With a revision that a change returned, older data refuses. */
  async checkAll(questions: Question[], minRevision?: string, signal?: AbortSignal): Promise<Decision[]> {
    const { body } = await this.#send(true, 'POST', '/api/v1/check', { requests: questions, min_revision: minRevision }, signal, this.#agent);
    const ds = (body as { decisions?: Decision[] } | undefined)?.decisions;
    if (!Array.isArray(ds) || ds.length !== questions.length) throw new Error('wardreeve: the server did not answer every question');
    return ds;
  }

  /** Which objects of a type may somebody act on? */
  async listObjects(question: Omit<Question, 'resource'> & { resource: { type: string } }, signal?: AbortSignal): Promise<Objects> {
    return (await this.#send(true, 'POST', '/api/v1/list-objects', { ...question, resource: { ...question.resource, id: '*' } }, signal)).body as Objects;
  }

  /** Adds and removes relationships in one step and returns the revision, for checkAll. Writing the same again changes nothing. */
  async write(app: string, change: { add?: Tuple[]; remove?: Tuple[] }, signal?: AbortSignal): Promise<string> {
    return (await this.#send(true, 'POST', `/api/v1/applications/${encodeURIComponent(app)}/relations`, change, signal)).revision;
  }

  /** Removes every relationship of a deleted object. The type is without the application's name. */
  async forget(app: string, type: string, id: string): Promise<void> {
    await this.do('DELETE', `/api/v1/applications/${[app, 'objects', type, id].map(encodeURIComponent).join('/')}`);
  }

  /** Any request of the API, described in its OpenAPI document. POST and PATCH are not repeated. */
  do(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<{ body: unknown; revision: string }> {
    return this.#send(method !== 'POST' && method !== 'PATCH', method, path, body, signal);
  }

  // ---------------------------------------------------------------- transport

  async #fetch(url: string, init: RequestInit, signal?: AbortSignal): Promise<{ status: number; headers: Headers; text: string }> {
    const late = AbortSignal.timeout(this.#o.timeout ?? 10_000);
    const r = await fetch(url, { ...init, redirect: 'error', signal: signal ? AbortSignal.any([signal, late]) : late });
    return { status: r.status, headers: r.headers, text: await r.text() };
  }

  async #send(again: boolean, method: string, path: string, body?: unknown, signal?: AbortSignal, agent?: string) {
    let renewed = false;
    for (let n = 1; ; n++) {
      const token = agent ? this.#o.agentToken ?? '' : await this.#access();
      let failure: unknown, wait: string | null = null;
      const caller = this.#o.requestID?.(), start = performance.now();
      const observe = (status: number, requestID: string, error?: unknown) => this.#o.observe?.({ method, path, attempt: n, status, requestID, milliseconds: performance.now() - start, error });
      let answered = '';
      try {
        const r = await this.#fetch((agent ?? this.issuer) + path, {
          method, headers: { authorization: `Bearer ${token}`, ...(body !== undefined && { 'content-type': 'application/json' }), ...(caller && { 'x-request-id': caller }) }, ...(body !== undefined && { body: JSON.stringify(body) }),
        }, signal).catch((e: unknown) => { observe(0, '', e); throw e; });
        observe(r.status, answered = r.headers.get('x-request-id') ?? '');
        if (r.status < 300) return { body: r.text ? JSON.parse(r.text) as unknown : undefined, revision: r.headers.get('x-authz-revision') ?? '' };
        failure = new WardreeveError(r.status, object(r.text) ?? {}, answered);
        wait = r.headers.get('retry-after');
        if (r.status === 401 && !renewed && !agent && !this.#o.apiToken) { // revoked or expired early: one more try
          renewed = true;
          if (this.#token?.value === token) this.#token = undefined;
          continue;
        }
        if (![429, 502, 503, 504].includes(r.status)) throw failure;
      } catch (e) {
        if (e === failure || e instanceof SyntaxError || signal?.aborted) throw e;
        failure = e; // the connection
      }
      if (!again || n >= (this.#o.attempts ?? 3)) throw failure;
      const seconds = Number(wait);
      await new Promise((done, stop) => { signal?.addEventListener('abort', () => stop(signal.reason as Error), { once: true }); setTimeout(done, wait !== null && seconds >= 0 && seconds <= 30 ? seconds * 1000 : 100 * 2 ** n * (0.5 + Math.random() / 2)); });
    }
  }

  async #access(): Promise<string> {
    if (this.#o.apiToken) return this.#o.apiToken;
    if (this.#token && Date.now() < this.#token.until) return this.#token.value;
    return this.#getting ??= this.grant({ grant_type: 'client_credentials', scope: (this.#o.scopes ?? ['authz.check', 'authz.write']).join(' '), resource: this.issuer + '/api' }).then(t => {
      this.#token = { value: t.access_token, until: Date.now() + (t.expires_in - Math.min(t.expires_in / 5, 30)) * 1000 };
      return t.access_token;
    }).finally(() => { this.#getting = undefined; });
  }

  /** Asks the token endpoint, for example with grant_type refresh_token. */
  async grant(form: Record<string, string>): Promise<Tokens> {
    const enc = (s: string) => new URLSearchParams([['', s]]).toString().slice(1); // RFC 6749 §2.3.1
    const { clientID = '', clientSecret } = this.#o;
    const r = await this.#fetch(this.issuer + '/oauth/token', {
      method: 'POST', body: new URLSearchParams(clientSecret ? form : { ...form, client_id: clientID }),
      headers: clientSecret ? { authorization: 'Basic ' + btoa(enc(clientID) + ':' + enc(clientSecret)) } : {},
    });
    const body = object(r.text);
    if (r.status !== 200 || typeof body?.['access_token'] !== 'string') {
      if (typeof body?.['error'] === 'string') throw new OAuthError(body['error'], String(body['error_description'] ?? ''));
      throw new WardreeveError(r.status, { detail: 'the token endpoint gave no token' });
    }
    return body as unknown as Tokens;
  }

  // ---------------------------------------------------------------- tokens

  async #open(token: string, typ: string, audience: string): Promise<JWTPayload> {
    try {
      const { payload, protectedHeader } = await jwtVerify(token, this.#keys, { algorithms: ['ES256', 'RS256', 'EdDSA'], typ, issuer: this.issuer, audience, clockTolerance: skew, requiredClaims: ['exp', 'iat'] });
      if (!protectedHeader.kid || payload.aud !== audience && !(Array.isArray(payload.aud) && payload.aud.length === 1) || payload.iat! > now() + skew) throw new TokenError();
      return payload;
    } catch (e) {
      if (e instanceof errors.JOSEError && !(e instanceof errors.JWKSTimeout) && !(e instanceof errors.JWKSInvalid) && e.code !== 'ERR_JOSE_GENERIC') throw new TokenError();
      throw e; // the keys cannot be had
    }
  }

  /**
   * Checks an access token (RFC 9068) without asking the server. It stays good until it expires,
   * five minutes by default, even if the session has ended since; check knows at once. Tokens bound
   * to a key or certificate are refused, because this method cannot see the proof.
   * @throws TokenError if the token is not good; other errors if that cannot be found out
   */
  async verify(token: string): Promise<Claims> {
    if (!this.#o.audience) throw new Error('wardreeve: options.audience is needed to verify tokens');
    const c = await this.#open(token, 'at+jwt', this.#o.audience);
    if (!c.sub || c['cnf'] !== undefined) throw new TokenError();
    return c as Claims;
  }

  /** Reads the message of a back-channel logout (the form field logout_token). End the session, or every session of the subject if there is none. */
  async signedOut(token: string): Promise<{ session?: string; subject?: string }> {
    const c = await this.#open(token, 'logout+jwt', this.#o.clientID ?? '');
    const events = c['events'] as Record<string, unknown> | undefined;
    if (!events?.['http://schemas.openid.net/event/backchannel-logout'] || c['nonce'] !== undefined || !c.sub && !c['sid']) throw new TokenError();
    return { ...(c['sid'] ? { session: c['sid'] as string } : {}), ...(c.sub ? { subject: c.sub } : {}) };
  }

  // ---------------------------------------------------------------- sign-in

  /** Returns the address to send the browser to, and what to keep until it comes back. */
  async begin(o: LoginOptions): Promise<{ url: string; login: Login }> {
    const login: Login = { state: random(), nonce: random(), verifier: random(), redirect: o.redirect, ...(o.strong && { strong: true }) };
    const challenge = base64(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(login.verifier))));
    const q = new URLSearchParams({ response_type: 'code', client_id: this.#o.clientID ?? '', redirect_uri: o.redirect, scope: o.scope ?? 'openid profile email', state: login.state, nonce: login.nonce, code_challenge: challenge, code_challenge_method: 'S256' });
    if (o.strong) q.set('acr_values', 'aal2');
    if (o.fresh) { q.set('prompt', 'login'); login.after = now(); }
    else if (o.maxAge) { q.set('max_age', String(Math.floor(o.maxAge))); login.after = now() - Math.floor(o.maxAge); }
    if (o.silent) q.set('prompt', 'none');
    else if (o.create) q.set('prompt', 'create');
    if (o.hint) q.set('login_hint', o.hint);
    return { url: `${this.issuer}/oauth/authorize?${q}`, login };
  }

  /** Takes the query that the browser brought back and returns the person. An error means that nobody is signed in. */
  async finish(login: Login, query: URLSearchParams | string): Promise<{ identity: Identity; tokens: Tokens }> {
    const q = new URLSearchParams(query);
    if (!login.state || q.get('state') !== login.state) throw new Error('wardreeve: the answer does not belong to this sign-in');
    if (q.get('iss') !== this.issuer) throw new Error('wardreeve: the answer comes from another server');
    const error = q.get('error');
    if (error) throw new OAuthError(error, q.get('error_description') ?? '');
    const tokens = await this.grant({ grant_type: 'authorization_code', code: q.get('code') ?? '', redirect_uri: login.redirect, code_verifier: login.verifier });
    const c = await this.#open(tokens.id_token ?? '', 'JWT', this.#o.clientID ?? '');
    if (!login.nonce || c['nonce'] !== login.nonce) throw new Error('wardreeve: the ID token belongs to another sign-in');
    if (login.strong && c['acr'] !== 'aal2') throw new Error('wardreeve: the person did not use two factors');
    if (login.after && !((c['auth_time'] as number) >= login.after - skew)) throw new Error('wardreeve: the person did not sign in again');
    const r = await this.#fetch(this.issuer + '/oauth/userinfo', { headers: { authorization: `Bearer ${tokens.access_token}` } });
    const info = r.status === 200 ? object(r.text) : undefined;
    if (!info || !c.sub || info['sub'] !== c.sub) throw new Error('wardreeve: the user information cannot be had'); // OpenID Connect Core §5.3.2
    return { identity: { ...c, ...info } as unknown as Identity, tokens };
  }

  /** The address that ends the person's session and then leads back. With the ID token of the sign-in, Wardreeve does not ask again whether they want that. */
  signOutURL(back: string, idToken?: string): string {
    return `${this.issuer}/oauth/logout?${new URLSearchParams({ client_id: this.#o.clientID ?? '', post_logout_redirect_uri: back, ...(idToken && { id_token_hint: idToken }) })}`;
  }

  /** The page where people manage passkeys, password, second factors and sessions. It leads back to the home page that is registered for the client (client_uri). */
  accountURL(): string {
    return `${this.issuer}/console/?${new URLSearchParams({ from: this.#o.clientID ?? '' })}#account/signin`;
  }

  // ---------------------------------------------------------------- Express, Connect and node:http

  /** Lets requests through that bring a good access token, as `req.wardreeve`, and answers others with 401. */
  authenticate() {
    return async (req: Authenticated, res: ServerResponse, next: (e?: unknown) => void): Promise<void> => {
      const [, token] = /^Bearer +(\S+)$/i.exec(req.headers.authorization ?? '') ?? [];
      try {
        if (!token) return void refuse(res, 401, 'An access token is needed.', 'Bearer');
        req.wardreeve = { token, claims: await this.verify(token) };
      } catch (e) {
        if (e instanceof TokenError) return void refuse(res, 401, 'The access token is not valid.', 'Bearer error="invalid_token"');
        return void refuse(res, 503, 'Access tokens cannot be checked right now.');
      }
      next();
    };
  }

  /** Belongs after authenticate. `of` finds the resource of a request; `supports` names the obligations that the handler carries out, from `req.wardreeve.decision`. */
  authorize<R extends Authenticated>(action: string, of: (req: R) => Resource | undefined | Promise<Resource | undefined>, supports: string[] = []) {
    return async (req: R, res: ServerResponse, next: (e?: unknown) => void): Promise<void> => {
      try {
        if (!req.wardreeve) throw new Error('wardreeve: authenticate must run before authorize');
        const resource = await of(req);
        if (!resource) return void refuse(res, 404, 'There is no such object.');
        const d = await this.check({ token: req.wardreeve.token, action, resource, supports });
        if (!d.allowed) {
          // RFC 9470: the application can ask the person to sign in again.
          const again = d.required?.find(o => o.kind === 'require_aal' || o.kind === 'reauthenticate' && o.args?.length === 1);
          return void refuse(res, again ? 401 : 403, d.message || 'You may not do this.', again && `Bearer error="insufficient_user_authentication", ${again.kind === 'require_aal' ? 'acr_values="aal2"' : `max_age="${again.args![0]}"`}`);
        }
        req.wardreeve.decision = d;
      } catch {
        return void refuse(res, 503, 'Access cannot be decided right now.');
      }
      next();
    };
  }
}

/** A request that authenticate let through. */
export interface Authenticated extends IncomingMessage { wardreeve?: { token: string; claims: Claims; decision?: Decision } }

function refuse(res: ServerResponse, status: number, text: string, challenge?: string | false): void {
  res.statusCode = status;
  if (challenge) res.setHeader('WWW-Authenticate', challenge);
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.end(text + '\n');
}
