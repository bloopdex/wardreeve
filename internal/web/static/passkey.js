// Passkeys: fetches the options from the server, asks the browser, and posts the answer as a form.

const bytes = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const text = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** Asks for a credential. options is what the server sent: {publicKey: ...}. */
export async function ask(kind, options, more = {}) {
  const pk = options.publicKey;
  pk.challenge = bytes(pk.challenge);
  if (pk.user) pk.user.id = bytes(pk.user.id);
  for (const list of [pk.allowCredentials, pk.excludeCredentials]) for (const c of list ?? []) c.id = bytes(c.id);
  const c = await navigator.credentials[kind]({ publicKey: pk, ...more });
  const r = c.response;
  const response = { clientDataJSON: text(r.clientDataJSON) };
  for (const k of ['attestationObject', 'authenticatorData', 'signature', 'userHandle']) if (r[k]) response[k] = text(r[k]);
  if (r.getTransports) response.transports = r.getTransports();
  return { id: c.id, rawId: text(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment ?? undefined, clientExtensionResults: c.getClientExtensionResults(), response };
}

/** Says what went wrong, in the words of the page. */
export function reason(e, say = document.querySelector('script[data-cancelled]')?.dataset) {
  if (e.name === 'NotAllowedError' || e.name === 'AbortError') return say.cancelled;
  if (e.name === 'InvalidStateError') return say.known;
  return e.message || say.failed;
}

/** Tells the browser which passkeys an account has, so that it stops offering others. Not every browser listens. */
export async function known(rpId, userId, ids, name, displayName) {
  const c = window.PublicKeyCredential;
  try {
    await c?.signalAllAcceptedCredentials?.({ rpId, userId, allAcceptedCredentialIds: ids });
    await c?.signalCurrentUserDetails?.({ rpId, userId, name, displayName });
  } catch { /* it keeps what it had */ }
}

async function options(form) {
  const r = await fetch(form.dataset.options, { method: 'POST' });
  const v = await r.json();
  if (!r.ok) throw new Error(v.detail);
  return v;
}

if (!window.PublicKeyCredential) for (const e of document.querySelectorAll('[data-without]')) e.hidden = false;
for (const form of document.querySelectorAll('form[data-passkey]')) {
  if (!window.PublicKeyCredential) break;
  form.hidden = false;
  if (form.dataset.lost) PublicKeyCredential.signalUnknownCredential?.({ rpId: form.dataset.domain, credentialId: form.dataset.lost }).catch(() => {});
  const kind = form.dataset.passkey;
  const problem = form.querySelector('[role=alert]');
  let waiting = new AbortController();
  const run = async more => {
    const c = await ask(kind, await options(form), more);
    form.elements.response.value = JSON.stringify(c);
    form.submit();
  };
  form.addEventListener('submit', async e => {
    e.preventDefault();
    waiting.abort();
    problem.hidden = true;
    const button = form.querySelector('button');
    button.disabled = true;
    try {
      await run({});
    } catch (e) {
      problem.textContent = reason(e);
      problem.hidden = false;
      button.disabled = false;
    }
  });
  // Offers passkeys in the list of saved usernames, where the browser can.
  if (kind === 'get' && document.querySelector('[autocomplete~=webauthn]') && await PublicKeyCredential.isConditionalMediationAvailable?.()) {
    run({ mediation: 'conditional', signal: waiting.signal }).catch(() => {});
  }
}
