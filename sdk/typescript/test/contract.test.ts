// The cases that every client library must pass. Run: go run ./sdk/contract sdk/typescript npm test
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { allows, visible, webhook, WebhookError, Account, WardreeveError, Client, OAuthError, TokenError, type Exchange } from '../src/index.ts';

const base = process.env['WARDREEVE_CONTRACT'];
if (!base) throw new Error('WARDREEVE_CONTRACT is not set; see the first line of this file');
const cases: any = await (await fetch(base + '/cases')).json();
const connect = (issuer: string, agent?: string, observe?: (e: Exchange) => void) => new Client(issuer, { clientID: cases.client_id, clientSecret: cases.client_secret, audience: cases.audience, agentToken: 'agent-token', requestID: () => 'caller-1', ...(agent && { agent }), ...(observe && { observe }) });

for (const x of cases.verify) test('verify: ' + x.name, async () => {
  const p = connect(x.issuer).verify(x.token);
  if (x.ok) assert.equal((await p).sub, x.subject);
  else await assert.rejects(p, e => e instanceof TokenError !== x.unavailable);
});

for (const x of cases.signed_out) test('signed out: ' + x.name, async () => {
  const p = connect(x.issuer).signedOut(x.token);
  if (x.ok) assert.deepEqual(await p, { ...(x.session && { session: x.session }), subject: x.subject });
  else await assert.rejects(p, TokenError);
});

for (const x of cases.finish) test('finish: ' + x.name, async () => {
  const p = connect(x.issuer).finish(x.login, x.query);
  if (x.ok) {
    const { identity, tokens } = await p;
    assert.equal(identity.name, 'Ulf Ü');
    assert.equal(identity.preferred_username, 'ulf');
    assert.ok(tokens.access_token);
  } else await assert.rejects(p, e => (e instanceof OAuthError ? e.code : '') === x.code);
});

for (const x of cases.own) test('own pages: ' + x.name, async () => {
  const c = connect(x.issuer), browser = { ip: '198.51.100.7', user_agent: 'Test Browser', languages: 'ja' };
  const at = await c.signIn(browser).begin({ strong: x.strong });
  assert.deepEqual([at.step, at.methods, at.providers?.[0]?.provider, at.person], ['identify', ['password', 'provider'], 'okta', undefined]);
  const p = c.signIn(browser).answer(at.attempt!, { method: 'password', login: 'ulf', password: x.password });
  if (!x.ok) return assert.rejects(p, e => (e instanceof WardreeveError ? e.code : '') === x.code);
  const done = await p;
  assert.deepEqual([done.step, done.attempt, done.person!.identity.name], ['done', undefined, 'Ulf Ü']);
  assert.equal((await c.account(done.person!.tokens.access_token, browser).get()).user.username, 'ulf');
});

for (const x of cases.calls) test('call: ' + x.name, async () => {
  const heard: Exchange[] = [];
  const c = connect(x.issuer, x.agent, e => heard.push(e));
  const q = { principal: 'p', action: 'read', resource: { type: 'docs.document', id: '1' } };
  const p: Promise<unknown> = x.do === 'check' ? c.checkAll([q, q]) : x.do === 'post' ? c.do('POST', '/api/v1/things', {}) : x.do === 'name' ? c.name('docs', 'document', { 1: 'Budget' }) : c.do('DELETE', '/api/v1/things/1');
  if (x.ok) await p;
  else await assert.rejects(p, e => (!x.status || (e as WardreeveError).requestID !== '' && heard.at(-1)?.requestID === (e as WardreeveError).requestID) && (e instanceof WardreeveError ? e.status : 0) === x.status && (!x.code || (e as WardreeveError).code === x.code));
  assert.equal(await (await fetch(x.issuer + '/count')).text(), String(x.requests));
  assert.deepEqual(heard.map(e => e.attempt), Array.from({ length: x.events }, (_, n) => n + 1));
});

test('a caller who hangs up', async () => {
  const x = cases.calls.find((x: { name: string }) => x.name === 'away'), heard: Exchange[] = [];
  await assert.rejects(connect(x.issuer, '', e => heard.push(e)).check({ principal: 'p', action: 'read', resource: { type: 'docs.document', id: '1' } }, AbortSignal.timeout(60)));
  assert.ok(heard.length < 3);
  await assert.rejects(connect(x.issuer).check({ principal: 'p', action: 'read', resource: { type: 'docs.document', id: '1' } }, AbortSignal.abort()));
});

for (const x of cases.webhooks) test('webhook: ' + x.name, async () => {
  for (const [headers, body] of [[x.headers, x.body], [new Headers(x.headers), new TextEncoder().encode(x.body)]]) {
    if (x.ok) { const e = await webhook(x.secret, headers, body); assert.deepEqual([e.id, e.type, e.data['name']], ['e1', 'user.created', 'Ulf Ü 日本']); }
    else await assert.rejects(webhook(x.secret, headers, body), (e: Error) => e instanceof WebhookError === (x.secret !== 'whsec_'));
  }
});

for (const x of cases.visible) test('visible: ' + x.name, () => {
  const before = structuredClone(x.record);
  if (x.ok) assert.deepEqual(visible(x.decision, x.record), x.want);
  else assert.throws(() => visible(x.decision, x.record));
  assert.deepEqual(x.record, before);
});

for (const x of cases.lists) test('list: ' + x.name, () => assert.equal(allows(x.list, x.object, ...x.inside ?? []), ({ yes: true, no: false } as Record<string, boolean>)[x.want]));

test('what must be confirmed', () => {
  assert.equal(Account.confirm(new Error()), undefined);
  assert.equal(Account.confirm(new WardreeveError(403, { code: 'forbidden' })), undefined);
  assert.deepEqual(Account.confirm(new WardreeveError(403, { code: 'step_up_required', required: [{ kind: 'require_aal', args: ['2'] }] })), { strong: true });
  assert.deepEqual(Account.confirm(new WardreeveError(403, { code: 'step_up_required', required: [{ kind: 'reauthenticate', args: ['3600'] }] })), { strong: false });
});

test('addresses', async () => {
  for (const bad of ['', 'id.example.com', 'http://id.example.com/t/a', 'ftp://localhost']) assert.throws(() => new Client(bad, {}));
  assert.throws(() => new Client('https://id.example.com/t/a', { agent: 'http://agent:8181' }));
  const c = new Client('https://id.example.com/t/a', { apiToken: 'agt_x' });
  for (const id of ['.', '..']) await assert.rejects(c.account('t').endSession(id), /not an ID/); // would be the address above: your sessions, or you
  for (const path of ['%2E%2e?x', '..\\tenant', '.\t./x']) await assert.rejects(c.do('DELETE', '/api/v1/me/sessions/' + path), /not an ID/);
  assert.throws(() => c.account(''));
});

test('begin', async () => {
  const { url, login } = await connect('https://id.example.com/t/a').begin({ redirect: 'https://app.test/callback', strong: true });
  const u = new URL(url), q = u.searchParams;
  assert.equal(u.pathname, '/t/a/oauth/authorize');
  assert.deepEqual([q.get('state'), q.get('nonce'), q.get('code_challenge_method'), q.get('acr_values')], [login.state, login.nonce, 'S256', 'aal2']);
  assert.ok(login.verifier.length >= 43 && q.get('code_challenge') !== login.verifier);
  const c = connect('https://id.example.com/t/a');
  assert.match((await c.begin({ redirect: 'https://app.test/callback', create: true })).url, /prompt=create/);
  assert.match((await c.begin({ redirect: 'https://app.test/', language: 'fr' })).url, /&ui_locales=fr$/);
  assert.match(c.signOutURL('https://app.test/', 'x.y'), /&id_token_hint=x\.y$/);
  assert.ok(!c.signOutURL('https://app.test/').includes('hint'));
  assert.match(c.accountURL(), /^https:\/\/id\.example\.com\/t\/a\/account\/\?from=.+$/);
});

test('an API tells where to sign in', () => {
  const at = (audience: string) => new Client('https://id.example.com/t/a', { clientID: 'x', audience }).describe(['tools.use']);
  assert.deepEqual(at('https://tools.example.com/mcp'), { address: 'https://tools.example.com/.well-known/oauth-protected-resource/mcp',
    description: { resource: 'https://tools.example.com/mcp', authorization_servers: ['https://id.example.com/t/a'], bearer_methods_supported: ['header'], scopes_supported: ['tools.use'] } });
  assert.equal(at('https://tools.example.com/').address, 'https://tools.example.com/.well-known/oauth-protected-resource');
  assert.throws(() => at('app:docs'));
});
