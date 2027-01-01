/**
 * Client for applications that use Wardreeve: it checks the access tokens that people bring, asks for
 * decisions, maintains relationships and signs people in.
 *
 *     const wardreeve = new Client('https://id.example.com/t/acme', { clientID, clientSecret, audience: 'https://docs.example.com' });
 *     const d = await wardreeve.check({ token, action: 'read', resource: { type: 'docs.document', id } });
 *     if (!d.allowed) ...   // an error is thrown, and is never a permit
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createLocalJWKSet, errors, jwtVerify, type JSONWebKeySet, type JWTPayload, type JWTVerifyGetKey } from 'jose';

export interface Options {
  clientID?: string;
  clientSecret?: string;
  /** agt_..., for scripts, instead of a client */
  apiToken?: string;
  /** for the client's own tokens; default authz.check and authz.write */
  scopes?: string[];
  /** what tokens for this application must name; needed by verify */
  audience?: string;
  /** the application serves what describe returns: authenticate says where */
  described?: boolean;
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
/**
 * What the obligations `mask_fields` and `limit_fields` leave of a record: hidden fields are null, and if only some may be
 * shown, the others are missing. Name both kinds in `supports`. Only fields at the top are looked at. A refusal throws.
 */
export function visible<T extends object>(decision: Decision, record: T): { [K in keyof T]?: T[K] | null } {
  if (decision.allowed !== true) throw new Error('wardreeve: a refusal shows nothing');
  // More than one of a kind, if several permits let a request through.
  const of = (kind: string) => decision.obligations?.filter(o => o.kind === kind) ?? [];
  const only = of('limit_fields'), hidden = of('mask_fields');
  if (hidden.some(o => !o.args?.length)) throw new Error('wardreeve: the decision does not say which fields to hide');
  // Without args two policies have no field in common, so nothing is left.
  return Object.fromEntries(Object.entries(record).filter(([k]) => only.every(o => o.args?.includes(k))).map(([k, v]) => [k, hidden.some(o => o.args!.includes(k)) ? null : v])) as { [K in keyof T]?: T[K] | null };
}
/** A filter for the application's own query: one of ids; or all, or inside one of under, but then neither one of except nor inside one. Check the conditional ones one by one, also if all or under would include them. `allows` does this for one object. */
export interface Objects {
  all: boolean; all_conditional: boolean; ids: string[] | null; conditional_ids: string[] | null;
  under: Ref[] | null; under_conditional: Ref[] | null; except: Ref[] | null; complete: boolean; revision: string;
}
/** Whether an object is in the list. `inside` names everything that it lies in, also the outer containers. undefined: only `check` can tell. */
export function allows(list: Objects, object: Ref, ...inside: Ref[]): boolean | undefined {
  const has = (refs: Ref[] | null, of: Ref[]) => !!refs?.some(x => of.some(y => x.type === y.type && x.id === y.id));
  const under = has(list.under, inside), maybe = has(list.under_conditional, inside), not = has(list.except, inside);
  if (list.ids?.includes(object.id)) return not || maybe ? undefined : true; // perhaps Wardreeve did not know that it lies there
  if (list.conditional_ids?.includes(object.id) || !list.complete) return undefined;
  if (not || has(list.except, [object])) return under || maybe ? undefined : false; // what it lies in disagrees
  return maybe || list.all_conditional ? undefined : list.all || under;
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
  /** of the pages, such as "fr". What the person chose themselves comes first */
  language?: string;
}
/**
 * A sign-in on its way. Keep it for this one browser, on the server or in an encrypted cookie, and
 * give it to finish. Whoever can change it can sign a person in to someone else's account.
 */
export interface Login { state: string; nonce: string; verifier: string; redirect: string; strong?: boolean; after?: number }

/** The browser that the application serves. Limits, risk rules, mails and the audit log go by it. */
export interface Browser {
  ip?: string; user_agent?: string;
  /** a random value of at least 20 characters that the application keeps in a cookie of this browser */
  device?: string;
  /** its header Accept-Language, or the language of the application's pages: reasons and mails come in it */
  languages?: string;
}
/** A sign-in on the application's own pages. Keep it on the server, or in an encrypted cookie, for this one browser. */
export interface Attempt { flow: string; nonce: string; verifier: string; strong?: boolean }
export type Method = 'password' | 'passkey' | 'email' | 'provider' | 'totp' | 'sms' | 'recovery' | 'new_password' | 'enroll_passkey' | 'enroll_totp';
/** Where such a sign-in stands, for the application's page to show. */
export interface Stage {
  /** absent when it is over */
  attempt?: Attempt;
  step: 'identify' | 'second' | 'confirm_email' | 'password' | 'enroll' | 'blocked' | 'done' | 'linked';
  /** what answer takes now */
  methods: Method[];
  kind?: 'login' | 'invite' | 'recover';
  /** once it is known who it is */
  user?: { username: string; name?: string };
  providers?: Provider[];
  /** people can register themselves */
  sign_up?: boolean;
  min_password?: number;
  /** of a new second factor: show them once */
  recovery_codes?: string[];
  /** when it is done */
  person?: { identity: Identity; tokens: Tokens };
}
/** provider says whose sign it is, for an icon: google, github, microsoft, okta, oidc for any other … */
export interface Provider { id: string; slug: string; name: string; provider: string }
export interface Wanted {
  /** default "openid profile email" */
  scope?: string;
  /** with two factors */
  strong?: boolean;
  /** the API that the access token is for, if not the application's own */
  resource?: string;
}
export interface Answer {
  method: Method; login?: string; password?: string; code?: string;
  /** what wardreeve-client/browser returned */
  response?: unknown;
  /** of a new passkey */
  name?: string;
  /** what came to return_to */
  query?: Record<string, string>;
}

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

/** What a webhook tells. Delivery is at least once: ignore an ID that you have seen. */
export interface WebhookEvent { id: string; /** such as user.created */ type: string; at: string; /** who did it */ actor: string; /** what it was done to */ target: string; outcome: string; data: Record<string, unknown> }
/** A message that is not from Wardreeve, or not of these minutes. Answer it with 400. */
export class WebhookError extends Error {
  constructor() { super('wardreeve: the message of the webhook is not genuine'); this.name = 'WebhookError'; }
}
/**
 * Reads a message of a webhook.
 *
 * @param secret as it was shown when the webhook was made (whsec_...)
 * @param body of the request as it came, not parsed: `await request.text()`, or `express.raw({ type: 'application/json' })`
 */
export async function webhook(secret: string, headers: Headers | Record<string, string | string[] | undefined>, body: string | Uint8Array): Promise<WebhookEvent> {
  let key: Uint8Array<ArrayBuffer>;
  try { key = Uint8Array.from(atob(secret.replace(/^whsec_/, '')), c => c.charCodeAt(0)); } catch { key = new Uint8Array(); }
  if (!key.length) throw new Error('wardreeve: this is no secret of a webhook');
  const of = (name: string) => { const v = headers instanceof Headers ? headers.get(name) : headers[name]; return typeof v === 'string' ? v : ''; };
  const at = of('webhook-timestamp');
  if (!/^\d{1,12}$/.test(at) || Math.abs(now() - Number(at)) > 300) throw new WebhookError();
  const raw = typeof body === 'string' ? new TextEncoder().encode(body) : body, head = new TextEncoder().encode(`${of('webhook-id')}.${at}.`), all = new Uint8Array(head.length + raw.length);
  all.set(head);
  all.set(raw, head.length);
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  for (const s of of('webhook-signature').split(' ')) if (s.startsWith('v1,')) { // two while a secret changes
    let mark: Uint8Array<ArrayBuffer>;
    try { mark = Uint8Array.from(atob(s.slice(3)), c => c.charCodeAt(0)); } catch { continue; }
    if (!await crypto.subtle.verify('HMAC', k, mark, all)) continue;
    let event;
    try { event = JSON.parse(new TextDecoder().decode(raw)); } catch { /* below */ }
    if (typeof event?.type === 'string') return event;
  }
  throw new WebhookError();
}

/** Who makes a request, and the permit if admit asked for one. */
export interface Access { token: string; claims: Claims; decision?: Decision }
/** What a request wants to do. `supports` names the obligations that the application carries out, from the decision. */
export interface Ask { action: string; resource: Resource; supports?: string[] }
/** A request that must not go on, and how to answer it: 401, 403, or 503 if Wardreeve cannot be asked. */
export class Refusal extends Error {
  status: number; code: string;
  /** for the header WWW-Authenticate */
  challenge: string | undefined;
  constructor(status: number, code: string, message: string, challenge?: string, cause?: unknown) { super(message, { cause }); this.name = 'Refusal'; this.status = status; this.code = code; this.challenge = challenge; }

  get headers(): Record<string, string> { return { 'content-type': 'application/problem+json', ...(this.challenge && { 'www-authenticate': this.challenge }) }; }
  get problem() { return { type: 'about:blank', title: ({ 401: 'Unauthorized', 403: 'Forbidden', 503: 'Service Unavailable' } as Record<number, string>)[this.status] ?? 'Error', status: this.status, code: this.code, detail: this.message }; }
  /** The answer, for frameworks with the Response of the web. */
  response(): Response { return new Response(JSON.stringify(this.problem), { status: this.status, headers: this.headers }); }
}

const skew = 30; // seconds that clocks may differ
const now = () => Math.floor(Date.now() / 1000);
const base64 = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const random = () => base64(crypto.getRandomValues(new Uint8Array(32)));
const challenge = async (verifier: string) => base64(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
const object = (s: string): Record<string, unknown> | undefined => { try { const v = JSON.parse(s); return v && typeof v === 'object' ? v : undefined; } catch { return undefined; } };

function address(s: string): string {
  const u = new URL(s);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname))) throw new Error(`wardreeve: "${s}" is not an https address`);
  while (s.endsWith('/')) s = s.slice(0, -1);
  return s;
}

/** Statuses that another try may change. */
const passing = (status: number) => [429, 502, 503, 504].includes(status);
const repeatable = (method: string) => !/^(post|patch)$/i.test(method);
/** Milliseconds to wait after the nth try. */
const pause = (n: number) => 100 * 2 ** n * (0.5 + Math.random() / 2);
/** Waits for something that goes on for others, until this caller hangs up. */
const unless = <T>(signal: AbortSignal | undefined, p: Promise<T>) => !signal ? p : new Promise<T>((done, stop) => {
  const no = () => stop(signal.reason as Error);
  if (signal.aborted) no();
  signal.addEventListener('abort', no, { once: true });
  p.then(done, stop).finally(() => signal.removeEventListener('abort', no));
});

/**
 * Finds keys of the server. A withdrawn one stops working after ten minutes; an unknown ID fetches them again, at most every 30 seconds, so
 * that invented IDs cannot keep the application busy; while the server is away, the known keys do for an hour.
 */
function keysOf(fetch: () => Promise<JSONWebKeySet>): JWTVerifyGetKey {
  let set: ReturnType<typeof createLocalJWKSet> | undefined, at = 0, tried = 0, asking: Promise<void> | undefined;
  return async (head, token) => {
    const find = async () => { try { return await set?.(head, token); } catch (e) { if (e instanceof errors.JWKSNoMatchingKey) return undefined; throw e; } };
    let key = await find(), failure: unknown;
    if (!(key && Date.now() - at < 600_000) && (asking || !set || Date.now() - tried >= 30_000)) {
      asking ??= (async () => {
        tried = Date.now();
        set = createLocalJWKSet(await fetch());
        at = tried;
      })().finally(() => { asking = undefined; });
      try { await asking; } catch (e) { failure = e; }
      key = await find();
    }
    if (failure && !key || key && Date.now() - at > 3_600_000) throw failure ?? new Error('wardreeve: the signing keys could not be fetched for an hour');
    if (!key) throw new errors.JWKSNoMatchingKey();
    return key;
  };
}

/** Make one and keep it. */
export class Client {
  readonly issuer: string;
  #o: Options;
  #agent: string | undefined;
  #token: { value: string; until: number } | undefined;
  #getting: Promise<string> | undefined;
  #keys: JWTVerifyGetKey;

  /** @param issuer the address of the tenant, as in its tokens */
  constructor(issuer: string, options: Options) {
    this.issuer = address(issuer);
    this.#o = options;
    this.#agent = options.agent ? address(options.agent) : undefined;
    this.#keys = keysOf(async () => {
      const r = await this.#fetch(this.issuer + '/oauth/jwks', {});
      if (r.status !== 200) throw new Error(`wardreeve: the signing keys cannot be fetched (${r.status})`);
      return JSON.parse(r.text) as JSONWebKeySet;
    });
  }

  // ---------------------------------------------------------------- decisions

  /** Every method with a signal ends when it does. */
  async check(question: Question, signal?: AbortSignal): Promise<Decision> { return (await this.checkAll([question], undefined, signal))[0]!; }

  /** Up to 200 questions, answered from the same state. With a revision that a change returned, older data refuses. */
  async checkAll(questions: Question[], minRevision?: string, signal?: AbortSignal): Promise<Decision[]> {
    const { body } = await this.#send(true, 'POST', '/api/v1/check', { requests: questions, min_revision: minRevision }, signal, this.#agent ? { base: this.#agent, token: this.#o.agentToken ?? '' } : undefined);
    const ds = (body as { decisions?: Decision[] } | undefined)?.decisions;
    if (!Array.isArray(ds) || ds.length !== questions.length) throw new Error('wardreeve: the server did not answer every question');
    if (!ds.every(d => typeof d.allowed === 'boolean')) throw new Error('wardreeve: the answer has no verdict');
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

  /**
   * Says what objects of a type are called, by their IDs, so that whoever manages access finds and recognizes them: at
   * most 1000 at a time. An empty name forgets it. The type is without the application's name.
   */
  async name(app: string, type: string, names: Record<string, string>): Promise<void> {
    await this.do('PUT', `/api/v1/applications/${encodeURIComponent(app)}/objects`, { objects: Object.entries(names).map(([id, name]) => ({ type, id, name })) });
  }

  /** Any request of the API, described in its OpenAPI document. POST and PATCH are not repeated. */
  do(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<{ body: unknown; revision: string }> {
    return this.#send(repeatable(method), method, path, body, signal);
  }

  /** The sign-in on the application's own pages, for one browser. The client needs the scope login, here in options.scopes and in its registration. */
  signIn(browser: Browser): SignIn {
    const { languages, ...known } = browser;
    return new SignIn(this, (path, body) => this.#send(false, 'POST', '/api/v1/login' + path, { ...body, browser: known }, undefined, { headers: { ...(languages && { 'accept-language': languages }) } }), tokens => this.#person(tokens));
  }

  /** The account of the person whose access token this is, for the application's own account pages. */
  account(token: string, browser: Browser = {}): Account {
    if (!token) throw new Error("wardreeve: an account needs the person's access token");
    const { languages, ...known } = browser;
    const headers = { ...(browser.ip && { 'x-browser-ip': browser.ip }), ...(browser.user_agent && { 'x-browser-agent': browser.user_agent }), ...(languages && { 'accept-language': languages }) };
    return new Account(known, async (method, path, body) => (await this.#send(repeatable(method), method, path, body, undefined, { token, headers })).body);
  }

  // ---------------------------------------------------------------- transport

  async #fetch(url: string, init: RequestInit, signal?: AbortSignal): Promise<{ status: number; headers: Headers; text: string }> {
    const late = AbortSignal.timeout(this.#o.timeout ?? 10_000);
    const r = await fetch(url, { ...init, redirect: 'error', signal: signal ? AbortSignal.any([signal, late]) : late });
    return { status: r.status, headers: r.headers, text: await r.text() };
  }

  async #send(again: boolean, method: string, path: string, body?: unknown, signal?: AbortSignal, by?: { base?: string; token?: string; headers?: Record<string, string> }) {
    // Steps in a path that lead to another address: what belongs there is an ID, and no ID looks like them.
    if (/(^|\/)(\.|%2e){1,2}([/?#]|$)|[\\\x00-\x1f]/i.test(path)) throw new Error(`wardreeve: "${path.slice(path.lastIndexOf('/') + 1)}" is not an ID`);
    method = method.toUpperCase(); // fetch does it for some of them only
    let renewed = false;
    for (let n = 1; ; n++) {
      const own = by?.token === undefined, token = by?.token ?? await unless(signal, this.#access());
      let failure: unknown, wait: string | null = null;
      const caller = this.#o.requestID?.(), start = performance.now();
      const observe = (status: number, requestID: string, error?: unknown) => this.#o.observe?.({ method, path, attempt: n, status, requestID, milliseconds: performance.now() - start, error });
      let answered = '';
      try {
        const r = await this.#fetch((by?.base ?? this.issuer) + path, {
          method, headers: { ...by?.headers, authorization: `Bearer ${token}`, ...(body !== undefined && { 'content-type': 'application/json' }), ...(caller && { 'x-request-id': caller }) }, ...(body !== undefined && { body: JSON.stringify(body) }),
        }, signal).catch((e: unknown) => { observe(0, '', e); throw e; });
        observe(r.status, answered = r.headers.get('x-request-id') ?? '');
        if (r.status < 300) return { body: r.text ? JSON.parse(r.text) as unknown : undefined, revision: r.headers.get('x-authz-revision') ?? '' };
        failure = new WardreeveError(r.status, object(r.text) ?? {}, answered);
        wait = r.headers.get('retry-after');
        if (r.status === 401 && !renewed && own && !this.#o.apiToken) { // revoked or expired early: one more try
          renewed = true;
          if (this.#token?.value === token) this.#token = undefined;
          continue;
        }
        if (!passing(r.status)) throw failure;
      } catch (e) {
        if (e === failure || e instanceof SyntaxError || signal?.aborted) throw e;
        failure = e; // the connection
      }
      if (!again || n >= (this.#o.attempts ?? 3)) throw failure;
      const seconds = Number(wait);
      await unless(signal, new Promise<void>(done => { setTimeout(done, wait !== null && seconds >= 0 && seconds <= 30 ? seconds * 1000 : pause(n)); }));
    }
  }

  async #access(): Promise<string> {
    if (this.#o.apiToken) return this.#o.apiToken;
    if (this.#token && Date.now() < this.#token.until) return this.#token.value;
    return this.#getting ??= (async () => {
      for (let n = 1; ; n++) {
        try {
          const t = await this.grant({ grant_type: 'client_credentials', scope: (this.#o.scopes ?? ['authz.check', 'authz.write']).join(' '), resource: this.issuer + '/api' });
          this.#token = { value: t.access_token, until: Date.now() + (t.expires_in - Math.min(t.expires_in / 5, 30)) * 1000 };
          return t.access_token;
        } catch (e) {
          if (n >= (this.#o.attempts ?? 3) || e instanceof OAuthError && e.code !== 'temporarily_unavailable' || e instanceof WardreeveError && !passing(e.status)) throw e;
        }
        await new Promise(done => setTimeout(done, pause(n)));
      }
    })().finally(() => { this.#getting = undefined; });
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
    const q = new URLSearchParams({ response_type: 'code', client_id: this.#o.clientID ?? '', redirect_uri: o.redirect, scope: o.scope ?? 'openid profile email', state: login.state, nonce: login.nonce, code_challenge: await challenge(login.verifier), code_challenge_method: 'S256' });
    if (o.strong) q.set('acr_values', 'aal2');
    if (o.fresh) { q.set('prompt', 'login'); login.after = now(); }
    else if (o.maxAge) { q.set('max_age', String(Math.floor(o.maxAge))); login.after = now() - Math.floor(o.maxAge); }
    if (o.silent) q.set('prompt', 'none');
    else if (o.create) q.set('prompt', 'create');
    if (o.hint) q.set('login_hint', o.hint);
    if (o.language) q.set('ui_locales', o.language);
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
    return { identity: await this.#person({ ...login, tokens }), tokens };
  }

  async #person({ tokens, ...login }: { tokens: Tokens; nonce: string; strong?: boolean; after?: number }): Promise<Identity> {
    const c = await this.#open(tokens.id_token ?? '', 'JWT', this.#o.clientID ?? '');
    if (!login.nonce || c['nonce'] !== login.nonce) throw new Error('wardreeve: the ID token belongs to another sign-in');
    if (login.strong && c['acr'] !== 'aal2') throw new Error('wardreeve: the person did not use two factors');
    if (login.after && !((c['auth_time'] as number) >= login.after - skew)) throw new Error('wardreeve: the person did not sign in again');
    const r = await this.#fetch(this.issuer + '/oauth/userinfo', { headers: { authorization: `Bearer ${tokens.access_token}` } });
    const info = r.status === 200 ? object(r.text) : undefined;
    if (!info || !c.sub || info['sub'] !== c.sub) throw new Error('wardreeve: the user information cannot be had'); // OpenID Connect Core §5.3.2
    return { ...c, ...info } as unknown as Identity;
  }

  /** The address that ends the person's session and then leads back. With the ID token of the sign-in, Wardreeve does not ask again whether they want that. */
  signOutURL(back: string, idToken?: string): string {
    return `${this.issuer}/oauth/logout?${new URLSearchParams({ client_id: this.#o.clientID ?? '', post_logout_redirect_uri: back, ...(idToken && { id_token_hint: idToken }) })}`;
  }

  /** Wardreeve's own page where people manage passkeys, password, second factors and sessions, for applications without one. It leads back to the home page that is registered for the client (client_uri). */
  accountURL(): string {
    return `${this.issuer}/account/?${new URLSearchParams({ from: this.#o.clientID ?? '' })}`;
  }

  /**
   * What an API says about itself, so that programs which know only its address, such as assistants that use an MCP server, find the way to sign in (RFC 9728).
   * Serve the description as JSON, to everybody, at the address. The audience must be the https address of the API, exactly as its users write it. `scopes` are what they may ask for.
   */
  describe(scopes: string[] = []): { address: string; description: Record<string, unknown> } {
    const audience = this.#o.audience ?? '';
    if (!/^https?:\/\/[^/#]+[^#]*$/.test(audience)) throw new Error(`wardreeve: the audience "${audience}" is not the address of an API`);
    const u = new URL(audience);
    return { address: u.origin + '/.well-known/oauth-protected-resource' + u.pathname.replace(/\/$/, '') + u.search,
      description: { resource: audience, authorization_servers: [this.issuer], bearer_methods_supported: ['header'], ...(scopes.length && { scopes_supported: scopes }) } };
  }

  // ---------------------------------------------------------------- requests with access tokens

  /**
   * Lets a request through that brings a good access token, and with `ask` only if whoever brings it may do that. Otherwise it throws a Refusal, which says
   * how to answer. It takes the Request of the web (Hono, Next.js, Remix, SvelteKit, Workers) as well as those of Node.js (Fastify, NestJS):
   *
   *     const access = await wardreeve.admit(request, { action: 'read', resource: { type: 'docs.document', id } });
   */
  async admit(request: { headers: Headers | Record<string, string | string[] | undefined> }, ask?: Ask): Promise<Access> {
    const where = this.#o.described ? `resource_metadata="${this.describe().address}"` : '';
    const h = request.headers, header = h instanceof Headers ? h.get('authorization') : h['authorization'];
    const [, token] = /^Bearer +(\S+)$/i.exec(typeof header === 'string' ? header : '') ?? [];
    if (!token) throw new Refusal(401, 'invalid_token', 'An access token is needed.', where ? 'Bearer ' + where : 'Bearer');
    let access: Access;
    try {
      access = { token, claims: await this.verify(token) };
    } catch (e) {
      if (e instanceof TokenError) throw new Refusal(401, 'invalid_token', 'The access token is not valid.', 'Bearer error="invalid_token"' + (where && ', ' + where), e);
      throw new Refusal(503, 'unavailable', 'Access tokens cannot be checked right now.', undefined, e);
    }
    return ask ? { ...access, decision: await this.#may(access, ask) } : access;
  }

  async #may(access: Access, ask: Ask): Promise<Decision> {
    let d: Decision;
    try {
      d = await this.check({ token: access.token, supports: [], ...ask });
    } catch (e) {
      throw new Refusal(503, 'unavailable', 'Access cannot be decided right now.', undefined, e);
    }
    if (d.allowed) return access.decision ? { ...d, obligations: [...access.decision.obligations ?? [], ...d.obligations ?? []] } : d;
    // RFC 9470: the application can ask the person to sign in again.
    const again = d.required?.find(o => o.kind === 'require_aal' || o.kind === 'reauthenticate' && o.args?.length === 1), why = d.message || 'You may not do this.';
    if (again) throw new Refusal(401, 'step_up_required', why, `Bearer error="insufficient_user_authentication", ${again.kind === 'require_aal' ? 'acr_values="aal2"' : `max_age="${again.args![0]}"`}`);
    throw new Refusal(403, d.reason || 'forbidden', why);
  }

  /** For Express, Connect and node:http: lets requests through that bring a good access token, as `req.wardreeve`, and answers others with 401. */
  authenticate() {
    return async (req: Authenticated, res: ServerResponse, next: (e?: unknown) => void): Promise<void> => {
      try {
        const access = await this.admit(req), before = req.wardreeve?.decision; // of an authorize further out
        req.wardreeve = before ? { ...access, decision: before } : access;
      } catch (e) {
        return refuse(res, e, 'Access tokens cannot be checked right now.');
      }
      next();
    };
  }

  /** Belongs after authenticate. `of` finds the resource of a request; `supports` names the obligations that the handler carries out, from `req.wardreeve.decision`. After several of them it holds the last permit, with the obligations of all. */
  authorize<R extends Authenticated>(action: string, of: (req: R) => Resource | undefined | Promise<Resource | undefined>, supports: string[] = []) {
    return async (req: R, res: ServerResponse, next: (e?: unknown) => void): Promise<void> => {
      try {
        if (!req.wardreeve) throw new Error('wardreeve: authenticate must run before authorize');
        const resource = await of(req);
        if (!resource) throw new Refusal(404, 'not_found', 'There is no such object.');
        req.wardreeve.decision = await this.#may(req.wardreeve, { action, resource, supports });
      } catch (e) {
        return refuse(res, e, 'Access cannot be decided right now.');
      }
      next();
    };
  }
}

const json = (r: { body: unknown }) => r.body as never;
type Post = (path: string, body: object) => Promise<{ body: unknown }>;

/**
 * Signs people in, registers them and gets them back in on the application's own pages. Everything here
 * happens on the application's server; the browser sees only what the application shows.
 *
 *     let at = await wardreeve.signIn(browser).begin({ scope: 'openid profile email account account.manage' });
 *     // keep at.attempt for this browser, show at.methods, and with what the person gave:
 *     at = await wardreeve.signIn(browser).answer(at.attempt!, { method: 'password', login, password });
 *     if (at.person) ...   // signed in; otherwise show at.step, such as "second"
 *
 * A WardreeveError has the code "wrong" if the answer was, "too_many_attempts" after too many, and
 * "login_expired" if the person has to begin again.
 */
export class SignIn {
  #c: Client; #send: Post; #person: (l: { tokens: Tokens; nonce: string; strong?: boolean }) => Promise<Identity>;
  /** @internal */
  constructor(c: Client, send: Post, person: (l: { tokens: Tokens; nonce: string; strong?: boolean }) => Promise<Identity>) { this.#c = c; this.#send = send; this.#person = person; }

  async #post(path: string, body: object): Promise<never> { return json(await this.#send(path, body)); }

  async #wanted(w: Wanted): Promise<{ body: object; attempt: Attempt }> {
    const attempt = { flow: '', nonce: random(), verifier: random(), ...(w.strong && { strong: true }) };
    return { attempt, body: { scope: w.scope ?? 'openid profile email', nonce: attempt.nonce, code_challenge: await challenge(attempt.verifier), ...(w.strong && { acr_values: 'aal2' }), ...(w.resource && { resource: w.resource }) } };
  }

  async #stage(attempt: Attempt, s: Omit<Stage, 'attempt'> & { flow?: string; code?: string }): Promise<Stage> {
    const { flow, code, ...stage } = s;
    if (stage.step === 'linked') return stage;
    if (stage.step !== 'done') return { ...stage, attempt: { ...attempt, flow: flow ?? attempt.flow } };
    const tokens = await this.#c.grant({ grant_type: 'authorization_code', code: code ?? '', code_verifier: attempt.verifier });
    return { ...stage, person: { tokens, identity: await this.#person({ tokens, nonce: attempt.nonce, ...(attempt.strong && { strong: true }) }) } };
  }

  /** Begins. With the access token of somebody who is signed in they confirm that it is them, and their session goes on: for Account.confirm. */
  async begin(w: Wanted & { /** a username or email address */ hint?: string; accessToken?: string } = {}): Promise<Stage> {
    const { attempt, body } = await this.#wanted(w);
    return this.#stage(attempt, await this.#post('', { ...body, ...(w.hint && { login_hint: w.hint }), ...(w.accessToken && { access_token: w.accessToken }) }));
  }

  /** Where it stands, for a page that was loaded again. */
  async step(attempt: Attempt): Promise<Stage> { return this.#stage(attempt, await this.#post('/step', { flow: attempt.flow })); }

  /**
   * What a method needs first: options for a passkey, a key for an authenticator app, a code that goes out by mail or SMS, or
   * the address of a provider to send the browser to. For provider give its slug, or a login to find the one of that
   * domain (without one, location is absent), and return_to, a redirect address of the client.
   */
  prepare(attempt: Attempt, method: Method, more: { login?: string; provider?: string; return_to?: string } = {}): Promise<{ options?: unknown; key?: string; uri?: string; qr?: string; location?: string }> {
    return this.#post('/prepare', { flow: attempt.flow, method, ...more });
  }

  /** Answers the step with one of its methods. */
  async answer(attempt: Attempt, answer: Answer): Promise<Stage> { return this.#stage(attempt, await this.#post('/answer', { flow: attempt.flow, ...answer })); }

  /** Registers somebody. A link to finish it goes to their address; the answer is the same if they already have an account. */
  async register(p: { username: string; email: string; name?: string; password: string }): Promise<void> { await this.#post('/register', p); }

  /** Sends a recovery link, if there is such an account. The answer does not say. */
  async recover(login: string): Promise<void> { await this.#post('/recover', { login }); }

  /** What a link from a mail is for. Ask this when the page opens, and open the link after a click: mail scanners visit links too. */
  async look(token: string): Promise<'invite' | 'recover' | 'signup' | 'verify'> { return (await this.#post('/link', { token }) as { purpose: never }).purpose; }

  /** Opens a link from a mail, once. done says what happened; stage is how it goes on, if it does. */
  async open(token: string, w: Wanted = {}): Promise<{ purpose: string; done?: string; stage?: Stage }> {
    const { attempt, body } = await this.#wanted(w);
    const { login, ...out } = await this.#post('/link', { ...body, token, open: true }) as { purpose: string; done?: string; login?: Omit<Stage, 'attempt'> };
    return { ...out, ...(login && { stage: await this.#stage(attempt, login) }) };
  }

  /** Signs out: ends the session (sid of the identity), here and in other applications. */
  async end(session: string): Promise<void> { await this.#post('/end', { session }); }
}

/** How somebody signs in. */
export interface Factors {
  password: boolean;
  passkeys: { id: string; name: string; created_at: string; last_used_at?: string; synced: boolean }[] | null;
  totps: { id: string; name: string; created_at: string; last_used_at?: string }[] | null;
  recovery_codes_left: number;
}
export interface Person { id: string; username: string; email?: string; email_verified: boolean; name: string; phone?: string }
export interface Session { id: string; created_at: string; last_seen_at: string; expires_at: string; ip: string; user_agent: string; amr: string[]; aal: number }
export interface Linked { connection_id: string; connection: string; subject: string; created_at: string; last_login_at?: string }

/**
 * Somebody's own account. Reading needs the scope account of the person's token, changing how they sign in
 * account.manage, and a sign-in within the last hour with their second factor, if they have one: if confirm(error)
 * is not undefined, let them confirm with signIn(browser).begin({ accessToken, ... }) and try again.
 */
export class Account {
  #browser: Browser; #do: (method: string, path: string, body?: unknown) => Promise<unknown>;
  /** @internal */
  constructor(browser: Browser, send: (method: string, path: string, body?: unknown) => Promise<unknown>) { this.#browser = browser; this.#do = send; }

  /** Any other request of the API as this person. */
  do(method: string, path: string, body?: unknown): Promise<unknown> { return this.#do(method, path, body); }
  #me(method: string, path = '', body?: unknown): Promise<never> { return this.#do(method, '/api/v1/me' + path, body) as Promise<never>; }

  /** What the person has to do before the change, if the error says so: strong means with two factors. */
  static confirm(e: unknown): { strong: boolean } | undefined {
    const kinds = e instanceof WardreeveError && e.code === 'step_up_required' ? e.required.map(o => o.kind) : [];
    return kinds.length ? { strong: kinds.includes('require_aal') } : undefined;
  }

  get(): Promise<{ user: Person; factors: Factors; min_password: number; session?: Session; /** A new address, until its link was opened. */ pending_email?: string; /** For keepPasskeys. */ passkey_domain?: string }> { return this.#me('GET'); }
  rename(name: string): Promise<Person> { return this.#me('PATCH', '', { name }); }
  /** A link goes to the new address, and once it was opened the account has it. Until then the old one stays, and get() names both. */
  setEmail(email: string): Promise<Person & { pending_email: string }> { return this.#me('PUT', '/email', { email }); }
  verifyEmail(): Promise<void> { return this.#me('POST', '/email/verify', {}); }
  /** Ends all other sessions. */
  setPassword(password: string): Promise<void> { return this.#me('PUT', '/password', { password }); }
  /** A passkey must remain. */
  removePassword(): Promise<void> { return this.#me('DELETE', '/password'); }
  beginPasskey(): Promise<{ ceremony: string; options: unknown }> { return this.#me('POST', '/passkeys/options', {}); }
  /** The first second factor brings recovery codes, to be shown once. */
  addPasskey(p: { ceremony: string; name: string; response: unknown }): Promise<{ recovery_codes?: string[] }> { return this.#me('POST', '/passkeys', p); }
  removePasskey(id: string): Promise<void> { return this.#me('DELETE', '/passkeys/' + encodeURIComponent(id)); }
  beginTOTP(): Promise<{ key: string; uri: string; qr: string }> { return this.#me('POST', '/totp', {}); }
  addTOTP(p: { name: string; code: string }): Promise<{ recovery_codes?: string[] }> { return this.#me('POST', '/totp/confirm', p); }
  removeTOTP(id: string): Promise<void> { return this.#me('DELETE', '/totp/' + encodeURIComponent(id)); }
  newRecoveryCodes(): Promise<{ recovery_codes: string[] }> { return this.#me('POST', '/recovery-codes', {}); }
  async sessions(): Promise<Session[]> { return (await this.#me('GET', '/sessions') as { items: Session[] }).items; }
  endSession(id: string): Promise<void> { return this.#me('DELETE', '/sessions/' + encodeURIComponent(id)); }
  /** Ends every session and token but this one. */
  endOtherSessions(): Promise<void> { return this.#me('DELETE', '/sessions'); }
  /** Accounts elsewhere that sign this person in. */
  async linked(): Promise<Linked[]> { return (await this.#me('GET', '/identities') as { items: Linked[] }).items; }
  /** Providers that can be connected. */
  async providers(): Promise<Provider[]> { return (await this.#me('GET', '/connections') as { items: Provider[] }).items; }
  /** Begins connecting an account elsewhere: keep the attempt, send the browser to location, and give what comes back to SignIn.answer with the method provider. */
  async link(provider: string, returnTo: string): Promise<{ attempt: Attempt; location: string }> {
    const { flow, location } = await this.#me('POST', '/identities', { provider, return_to: returnTo, browser: this.#browser }) as { flow: string; location: string };
    return { attempt: { flow, nonce: '', verifier: '' }, location };
  }
  /** @param connection the connection_id of what linked returned */
  unlink(connection: string): Promise<void> { return this.#me('DELETE', '/identities/' + encodeURIComponent(connection)); }
}

/** A request that authenticate let through. */
export interface Authenticated extends IncomingMessage { wardreeve?: Access }

function refuse(res: ServerResponse, e: unknown, otherwise: string): void {
  const r = e instanceof Refusal ? e : new Refusal(503, 'unavailable', otherwise);
  res.statusCode = r.status;
  if (r.challenge) res.setHeader('WWW-Authenticate', r.challenge);
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.end(r.message + '\n');
}
