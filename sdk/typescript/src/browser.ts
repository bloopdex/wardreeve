/**
 * Passkeys in the browser, for an application's own pages. The options come from the application's server,
 * which had them from SignIn.prepare or Account.beginPasskey, and the result goes back there. No token and
 * no secret belongs in the browser.
 *
 *     import { getPasskey } from 'wardreeve-client/browser';
 *     const response = await getPasskey(await post('/auth/passkey/options'));
 *     await post('/auth/passkey', { response });
 */

const bytes = (s: string) => Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
const text = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');

async function ask(kind: 'get' | 'create', options: unknown, more: object): Promise<object> {
  const pk = structuredClone(options as { publicKey: any }).publicKey;
  pk.challenge = bytes(pk.challenge);
  if (pk.user) pk.user.id = bytes(pk.user.id);
  for (const list of [pk.allowCredentials, pk.excludeCredentials]) for (const c of list ?? []) c.id = bytes(c.id);
  const c = await navigator.credentials[kind]({ publicKey: pk, ...more }) as PublicKeyCredential;
  const r = c.response as any, response: Record<string, unknown> = { clientDataJSON: text(r.clientDataJSON) };
  for (const k of ['attestationObject', 'authenticatorData', 'signature', 'userHandle']) if (r[k]) response[k] = text(r[k]);
  if (r.getTransports) response['transports'] = r.getTransports();
  return { id: c.id, rawId: text(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment ?? undefined, clientExtensionResults: c.getClientExtensionResults(), response };
}

/** Can this browser use passkeys at all? */
export const hasPasskeys = (): boolean => typeof window !== 'undefined' && 'PublicKeyCredential' in window;

/** Can it offer them in the list of saved usernames? The username field then needs autocomplete="username webauthn". */
export const suggestsPasskeys = async (): Promise<boolean> => hasPasskeys() && await PublicKeyCredential.isConditionalMediationAvailable?.() === true;

/** Lets the person use a passkey. With suggest it waits until they pick one from the list of usernames; end that with the signal before any other request. */
export const getPasskey = (options: unknown, o: { suggest?: boolean; signal?: AbortSignal } = {}): Promise<object> =>
  ask('get', options, { ...(o.suggest && { mediation: 'conditional' }), ...(o.signal && { signal: o.signal }) });

/** Lets the person make a passkey on this device, their phone or a security key. */
export const createPasskey = (options: unknown): Promise<object> => ask('create', options, {});

/**
 * Tells the browser which passkeys an account has now, and what it is called, so that it stops offering those that
 * were removed. Call it after a sign-in and after a change, with an account whose passkeys you just read. domain is
 * the passkey domain of the tenant. Browsers that cannot do this ignore it.
 */
export async function keepPasskeys(domain: string, account: { id: string; username: string; name?: string }, passkeys: { id: string }[]): Promise<void> {
  if (!hasPasskeys()) return;
  const c = PublicKeyCredential as any, userId = text(Uint8Array.from(account.id.replaceAll('-', '').match(/../g)!, x => parseInt(x, 16)).buffer);
  try {
    await c.signalAllAcceptedCredentials?.({ rpId: domain, userId, allAcceptedCredentialIds: passkeys.map(p => p.id) });
    await c.signalCurrentUserDetails?.({ rpId: domain, userId, name: account.username, displayName: account.name || account.username });
  } catch { /* it keeps what it had */ }
}

/** What went wrong with a passkey, in words for the person. */
export function passkeyProblem(e: unknown): string {
  const { name, message } = e as Error;
  if (name === 'NotAllowedError' || name === 'AbortError') return 'That was cancelled or took too long. Try again.';
  if (name === 'InvalidStateError') return 'This device already has a passkey for the account.';
  if (name === 'SecurityError') return 'Passkeys do not work at this address.';
  return message || 'The passkey did not work.';
}
