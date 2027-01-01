import assert from 'node:assert/strict';
import { test } from 'node:test';
import { called, brings, ceiling, chain, change, each, grants, kinds, kindWord, legible, lines, nameless, newcomers, obligation, partsOf, plain, proof, readable, readTuple, settingsOf, slug, suggest, tuple, withProof } from './pure.ts';

test('a merge patch turns the old into the new', () => {
  const old = { a: 1, b: { c: 1, d: [1] }, e: 'x' }, now = { a: 1, b: { d: [2] }, f: null };
  assert.deepEqual(change(old, now), { a: 1, b: { c: null, d: [2] }, e: null, f: null });
});

test('relationships are read as they are written', () => {
  for (const s of ['docs.document:7#viewer@user:ana', 'docs.document:a/b:c#viewer@group:g#member']) assert.equal(tuple(readTuple(s)), s);
  assert.throws(() => readTuple('docs.document:7'), /type:id#relation@type:id/);
});

test('an access is told apart by how it came about', () => {
  const on = 'docs.document:7', direct = { relation: 'viewer', on, via: [on + '#viewer@user:u'], granting: true };
  assert.deepEqual(kinds(direct, on), ['direct']);
  assert.deepEqual(kinds({ ...direct, until: '2027-01-01T00:00:00Z' }, on), ['direct', 'temporary']);
  const deep = { relation: 'viewer', on: 'docs.folder:1', via: ['group:g#member@user:u', 'docs.folder:1#viewer@group:g#member'], granting: true };
  assert.deepEqual(kinds(deep, on), ['through a group', 'inherited from above']);
  assert.deepEqual(chain(deep), [{ node: 'user:u' }, { node: 'group:g', by: 'member' }, { node: 'docs.folder:1', by: 'viewer' }]);
  assert.deepEqual(kinds({ relation: 'admin', on: 'tenant:t', via: ['tenant:t#role.admin@user:u'], granting: true }, on), ['from the whole organization']);
});

test('lines that stay, go and come', () => {
  assert.deepEqual(lines('a\nb\nc', 'a\nx\nc\nd'), [[' ', 'a'], ['-', 'b'], ['+', 'x'], [' ', 'c'], ['+', 'd']]);
  assert.deepEqual(lines('', ''), [[' ', '']]);
});

test('nothing is called by an ID that nobody can read', () => {
  const id = '0198c0de-0000-7000-8000-00000000ab12';
  assert.equal(plain('read_all'), 'Read all');
  assert.equal(kindWord('docs.meeting_note'), 'meeting note');
  assert.equal(nameless({ type: 'docs.document', id }), 'Unnamed document …ab12');
  assert.equal(nameless({ type: 'docs.document', id: 'budget-2027' }), 'Document budget-2027');
  assert.equal(nameless({ type: 'docs.document', id: '*' }), 'every document');
  assert.equal(nameless({ type: 'user', id: '*' }), 'everybody who is signed in');
  assert.equal(nameless({ type: 'user', id }, true), 'a deleted person');
  assert.equal(nameless({ type: 'session', id }, true), 'a session');
  assert.equal(nameless({ type: 'request', id }), 'an access request');
  assert.deepEqual(readable('admin on tenant:' + id + ' was not used. See docs.document:a/b, or https://x.example:80/y.'), ['admin on ', { type: 'tenant', id }, ' was not used. See ', { type: 'docs.document', id: 'a/b' }, ', or https://x.example:80/y.']);
});

test('only the account of a client is called by its name', () => {
  const username = 'client-0198c0de-0000-7000-8000-00000000ab12';
  assert.equal(called({ username, name: 'Web shop', kind: 'service' }), 'Web shop');
  assert.equal(called({ username, name: 'ada', kind: 'human' }), username);
});

test('a permission with a star gives the others', () => {
  for (const [have, want, is] of [['tenant:*', 'tenant:read', true], ['docs.*:read', 'docs.document:read', true], ['docs.*:read', 'docs.document:write', false], ['*:*', 'docs.document:write', true], ['docs.*:*', 'documents.x:read', false], ['tenant:read', 'tenant:*', false], ['application:read', 'application:read', true]] as const) assert.equal(grants(have, want), is, have + ' ' + want);
  assert.equal(slug('Éditeurs & Co. 2'), 'editeurs-co-2');
});

test('axes end at a round number', () => { assert.deepEqual([0, 3, 5, 11, 41, 100, 101].map(ceiling), [4, 4, 6, 20, 60, 100, 200]); });

test('suggestions fit the place', () => {
  const model = { types: { document: { actions: { read: [], write: [] }, attributes: { locked: 'bool' } } }, context: { ip: 'string?' }, principal: { department: 'string?' } };
  const at = (s: string) => suggest(s, model).options;
  assert.deepEqual(at('permit (principal, action == Action::"'), ['read', 'write']);
  assert.deepEqual(suggest('x action == Action::"wr', model), { typed: 'wr', options: ['write'] });
  assert.deepEqual(at('when { resource.lo'), ['locked']);
  assert.deepEqual(at('when { principal has d'), ['department']);
  assert.deepEqual(at('when { context.'), ['ip', 'sys']);
  assert.deepEqual(at('when { context.sys.em'), ['emergency']);
  assert.deepEqual(at('resource is '), ['document']);
  assert.deepEqual(at('@obligation("req'), ['require_aal 2', 'require_approval 1']);
  assert.deepEqual(at('@d'), ['description']);
  assert.deepEqual(at('unl'), ['unless']);
  assert.deepEqual(at('permit'), []);
  assert.deepEqual(at('// per'), []);
  assert.deepEqual(at('@message("per'), []);
});

test('conditions of an answer are said in words', () => {
  assert.equal(obligation({ kind: 'reauthenticate', args: ['300'] }), 'a sign-in within the last 5 minutes');
  assert.equal(obligation({ kind: 'rate', args: ['100/60'] }), 'at most 100 times in 1 minute');
  assert.equal(obligation({ kind: 'mask_fields', args: ['iban', 'tax_id'] }), 'hiding the fields iban, tax id');
  assert.equal(obligation({ kind: 'x_watermark' }), 'watermark');
});

test('the form of a provider and its settings say the same', () => {
  const field = (key: string, goes: string, pattern = '') => ({ key, goes, pattern, label: '', help: '', placeholder: '', type: 'text', required: true, advanced: false });
  const offer: any = { key: 'okta', kind: 'oidc', issuer: 'https://{server}', scopes: ['openid'], fields: [field('server', 'issuer', '[a-z.]+'), field('client_id', 'settings'), field('secret', 'secret')] };
  const s = settingsOf(offer, { 'f.server': 'https://a.okta.com/', 'f.client_id': 'x', 'f.secret': 'hidden', domains: [], groups: {}, mfa: '' }, { hidden: true, domains: ['old.example'] });
  assert.deepEqual(s, { provider: 'okta', issuer: 'https://a.okta.com', client_id: 'x', scopes: ['openid'] }); // no secret among them, and what was emptied is gone
  assert.deepEqual(partsOf(offer, 'https://a.okta.com'), { server: 'a.okta.com' });
  assert.equal(partsOf(offer, 'https://a.okta.com/oauth2/default'), undefined); // another address than the form can make
  const ldap: any = { key: 'ldap', kind: 'ldap', issuer: '', scopes: [], ldap: { filter: '(uid={login})', id: 'entryUUID' }, fields: [field('url', 'ldap'), field('filter', 'ldap')] };
  assert.deepEqual(settingsOf(ldap, { 'f.url': 'ldaps://x', 'f.filter': '' }).ldap, { id: 'entryUUID', url: 'ldaps://x' });
});

test('an event is chosen by its type or how it begins', () => {
  assert.ok(brings('*', 'user.created') && brings('user.', 'user.created') && brings('user.created', 'user.created') && !brings('role.', 'user.created'));
});

test('accounts are read from what other systems write', () => {
  assert.deepEqual(newcomers('\uFEFFusername;name;email_verified;attributes.team\r\nada;"Lovelace; ""Ada""";TRUE;math\r\n\r\nbob;;;\r\n'), [{ username: 'ada', name: 'Lovelace; "Ada"', email_verified: true, attributes: { team: 'math' } }, { username: 'bob' }]);
  assert.deepEqual(newcomers('username,name\n"a\nb",x'), [{ username: 'a\nb', name: 'x' }]);
  assert.deepEqual(newcomers('{"username":"a"}\n{"username":"b"}\n'), [{ username: 'a' }, { username: 'b' }]);
  assert.deepEqual(newcomers('[{"username":"a"}]'), [{ username: 'a' }]);
  for (const [bad, why] of [['name\nx', /username/], ['username,name\na', /Line 2/], ['username,name\n"a,b', /never closed/], ['username,must_change\na,maybe', /true or false/], ['[{', /not valid JSON/], ['username', /nobody/]] as const) assert.throws(() => newcomers(bad), why);
});

test('proof writes the subject as each platform does', () => {
  const subject = (way: string, v: Record<string, string>) => proof(way, v, 'https://id.test').workloads[0].subject;
  assert.equal(subject('github', { repo: 'acme/shop', ref: 'main', ids: '' }), 'repo:acme/shop:ref:refs/heads/main');
  assert.equal(subject('github', { repo: ' acme/shop ', ref: 'environment:production', ids: '12 / 345' }), 'repo:acme@12/shop@345:environment:production');
  assert.deepEqual(proof('gitlab', { repo: 'acme/web/shop', ref: 'main', server: 'https://git.acme.test/', ids: '7' }, 'https://id.test').workloads[0], { audience: 'https://id.test', issuer: 'https://git.acme.test', jwks_uri: 'https://git.acme.test/oauth/discovery/keys', subject: 'project_path:acme/web/shop:ref_type:branch:ref:main', claims: { project_id: '7' } });
  assert.equal(subject('kubernetes', { issuer: 'https://k', keys: 'https://k/jwks', namespace: 'shop', account: 'api' }), 'system:serviceaccount:shop:api');
  assert.deepEqual(proof('key', { key: '{"kty":"EC"}' }, '').jwks, { keys: [{ kty: 'EC' }] });
  assert.equal(proof('certificate', { name: 'CN=api,O=Acme' }, '').tls_client_auth_subject_dn, 'CN=api,O=Acme');
});

test('many things, of which one fails, go on where they stopped', async () => {
  const done: number[] = [];
  let broken = true;
  const run = each([1, 2, 3], x => { if (x === 2 && broken) throw new Error('away'); done.push(x); });
  await assert.rejects(run(), /away/);
  broken = false;
  await run();
  assert.deepEqual(done, [1, 2, 3]);
});

test('another way to prove oneself leaves nothing of the old one', () => {
  const job = proof('kubernetes', { issuer: 'i', keys: 'k', namespace: 'n', account: 'a' }, 'x'), one = withProof({ client_name: 'Job', token_endpoint_auth_method: 'client_secret_basic', tls_client_auth_san: 'old' }, job);
  assert.equal(one.tls_client_auth_san, undefined);
  assert.equal(withProof(one, job).workloads.length, 2);
  assert.deepEqual(withProof(one, proof('key', { key: 'https://a/keys' }, '')), { ...one, jwks_uri: 'https://a/keys' });
  assert.deepEqual(withProof({ ...one, token_endpoint_auth_method: 'tls_client_auth' }, proof('key', { key: 'https://a/keys' }, '')), { client_name: 'Job', token_endpoint_auth_method: 'private_key_jwt', jwks_uri: 'https://a/keys' });
  assert.deepEqual(withProof(one, proof('certificate', { name: 'a.test' }, '')), { client_name: 'Job', token_endpoint_auth_method: 'tls_client_auth', tls_client_auth_san: 'a.test' });
});

test('a value cannot pass for another one', () => {
  assert.equal(legible('Bea Müller'), 'Bea Müller');
  assert.equal(legible(12500000), '12500000');
  assert.equal(legible('x, amount = 5'), '"x, amount = 5"');
  assert.equal(legible(String.fromCodePoint(0x202e) + '5'), '"\\' + 'u202e5"');
  assert.equal(legible(['a, b', 'c']), '["a, b", c]');
});
