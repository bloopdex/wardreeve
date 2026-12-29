// The cases that every client library must pass. Run: go run ./sdk/contract sdk/typescript npm test
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { WardreeveError, Client, OAuthError, TokenError } from '../src/index.ts';

const base = process.env['WARDREEVE_CONTRACT'];
if (!base) throw new Error('WARDREEVE_CONTRACT is not set; see the first line of this file');
const cases: any = await (await fetch(base + '/cases')).json();
const connect = (issuer: string, agent?: string) => new Client(issuer, { clientID: cases.client_id, clientSecret: cases.client_secret, audience: cases.audience, agentToken: 'agent-token', ...(agent && { agent }) });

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

for (const x of cases.calls) test('call: ' + x.name, async () => {
  const c = connect(x.issuer, x.agent);
  const q = { principal: 'p', action: 'read', resource: { type: 'docs.document', id: '1' } };
  const p: Promise<unknown> = x.do === 'check' ? c.checkAll([q, q]) : x.do === 'post' ? c.do('POST', '/api/v1/things', {}) : c.do('DELETE', '/api/v1/things/1');
  if (x.ok) await p;
  else await assert.rejects(p, e => (e instanceof WardreeveError ? e.status : 0) === x.status && (!x.code || (e as WardreeveError).code === x.code));
  assert.equal(await (await fetch(x.issuer + '/count')).text(), String(x.requests));
});

test('addresses', () => {
  for (const bad of ['', 'id.example.com', 'http://id.example.com/t/a', 'ftp://localhost']) assert.throws(() => new Client(bad, {}));
  assert.throws(() => new Client('https://id.example.com/t/a', { agent: 'http://agent:8181' }));
});

test('begin', async () => {
  const { url, login } = await connect('https://id.example.com/t/a').begin({ redirect: 'https://app.test/callback', strong: true });
  const u = new URL(url), q = u.searchParams;
  assert.equal(u.pathname, '/t/a/oauth/authorize');
  assert.deepEqual([q.get('state'), q.get('nonce'), q.get('code_challenge_method'), q.get('acr_values')], [login.state, login.nonce, 'S256', 'aal2']);
  assert.ok(login.verifier.length >= 43 && q.get('code_challenge') !== login.verifier);
});
