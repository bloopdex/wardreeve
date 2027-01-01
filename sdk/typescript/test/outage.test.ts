// A server that goes away, or says nothing.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { Client, TokenError } from '../src/index.ts';

const minute = 60_000;

test('known keys do for an hour while the server is away', async t => {
  const pair = await generateKeyPair('ES256'), keys = [{ ...await exportJWK(pair.publicKey), kid: 'one', alg: 'ES256' }];
  let away = false, asked = 0;
  const server = createServer((_, res) => { asked++; res.statusCode = away ? 503 : 200; res.end(JSON.stringify({ keys })); });
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done));
  t.after(() => server.close());
  const issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`, c = new Client(issuer, { audience: 'api' });
  const verify = async (kid: string) => c.verify(await new SignJWT({ sub: 'ulf' }).setProtectedHeader({ alg: 'ES256', typ: 'at+jwt', kid }).setIssuer(issuer).setAudience('api').setIssuedAt().setExpirationTime('5m').sign(pair.privateKey));
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });

  await Promise.all([verify('one'), verify('one')]);
  await assert.rejects(verify('invented'), TokenError);
  assert.equal(asked, 1);
  away = true;
  t.mock.timers.tick(50 * minute);
  await verify('one');
  await verify('one');
  assert.equal(asked, 2);
  t.mock.timers.tick(11 * minute);
  await assert.rejects(verify('one'), e => !(e instanceof TokenError));
  await assert.rejects(verify('one'), e => !(e instanceof TokenError)); // between two tries too
  assert.equal(asked, 3);
  away = false;
  t.mock.timers.tick(minute);
  await verify('one');
});

test('a change is not repeated, however its method is written', async t => {
  const methods: string[] = [];
  const server = createServer((req, res) => { methods.push(req.method!); res.statusCode = 503; res.end('{}'); });
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done));
  t.after(() => server.close());
  const c = new Client(`http://127.0.0.1:${(server.address() as AddressInfo).port}`, { apiToken: 'agt_x' });
  await assert.rejects(c.do('post', '/api/v1/things', {}));
  await assert.rejects(c.do('patch', '/api/v1/things/1', {}));
  assert.deepEqual(methods, ['POST', 'PATCH']);
});

test('a caller who hangs up does not wait for the token that others want', async t => {
  const server = createServer(() => {}); // says nothing
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const c = new Client(`http://127.0.0.1:${(server.address() as AddressInfo).port}`, { clientID: 'x', clientSecret: 'y', timeout: 1_000, attempts: 1 });
  const q = { principal: 'p', action: 'read', resource: { type: 'docs.document', id: '1' } }, hung = new AbortController(), since = performance.now();
  const other = assert.rejects(c.check(q)), one = assert.rejects(c.check(q, hung.signal), { name: 'AbortError' });
  hung.abort();
  await one;
  assert.ok(performance.now() - since < 500);
  await other;
  assert.ok(performance.now() - since > 900); // it goes on for the other
});
