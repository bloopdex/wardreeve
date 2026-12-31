import assert from 'node:assert/strict';
import { test } from 'node:test';
import { keepPasskeys } from '../src/browser.ts';

test('the browser hears which passkeys an account has', async () => {
  const account = { id: '0198c0de-0000-7000-8000-00000000ab12', username: 'ada' }, said: unknown[] = [];
  await keepPasskeys('example.com', account, [{ id: 'AAAA' }]); // without passkeys nothing happens
  class PublicKeyCredential {
    static signalAllAcceptedCredentials = async (o: unknown) => { said.push(o); };
    static signalCurrentUserDetails = async () => { throw new TypeError('not today'); };
  }
  Object.assign(globalThis, { window: { PublicKeyCredential }, PublicKeyCredential });
  await keepPasskeys('example.com', account, [{ id: 'AAAA' }]);
  assert.deepEqual(said, [{ rpId: 'example.com', userId: Buffer.from('0198c0de00007000800000000000ab12', 'hex').toString('base64url'), allAcceptedCredentialIds: ['AAAA'] }]);
});
