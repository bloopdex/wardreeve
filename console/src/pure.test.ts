import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ceiling, chain, change, kinds, lines, readTuple, suggest, tuple } from './pure.ts';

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
