// What people do with their own account.
import { api, attempt, base, button, can, code, dialog, facts, get, h, head, me, p, pages, panel, refresh, reveal, scopeText, stepUp, sure, table, tabs, tag, toast, tone, when, wrong } from './core.js';
import { ask, reason } from './passkey.js';

const parts = now => tabs([['Profile', 'account'], ['Sign-in', 'account', 'signin'], ['Sessions', 'account', 'sessions'], ['Access', 'account', 'access'], ['Applications', 'account', 'applications'], ['API tokens', 'account', 'tokens'], ['Activity', 'account', 'activity']], now);

const keep = codes => codes?.length ? reveal('Keep your recovery codes', 'Each of these codes signs you in once if you lose your device. Print them or keep them in a safe place.', codes) : null;

async function profile() {
  const u = me.user;
  return [parts('account'), panel('', facts([['Username', u.username], ['Name', u.name], ['Email', u.email && [u.email, ' ', u.email_verified ? tag('confirmed', 'good') : tag('not confirmed', 'warn')]], ['Phone', u.phone], ['Organization', me.tenant.name], ['ID', code(u.id)]]),
    h('div', { class: 'row' },
      button('Change name', () => dialog({ title: 'Your name', form: [{ name: 'name', label: 'Name', value: u.name, max: 200, autocomplete: 'name' }], run: v => api('PATCH', 'me', v) }).then(ok => ok && refresh())),
      button('Change email', () => dialog({ title: 'Your email address', text: 'A link to confirm it is sent to the new address, and a notice to the old one.', form: [{ name: 'email', label: 'Email', type: 'email', value: u.email, required: true, autocomplete: 'email' }], run: v => api('PUT', 'me/email', v) }).then(ok => ok && refresh())),
      u.email && !u.email_verified && button('Send the link again', () => attempt(() => api('POST', 'me/email/verify'), 'A link is on its way.'))))];
}

async function addPasskey() {
  const start = await attempt(() => api('POST', 'me/passkeys/options'));
  if (!start) return;
  let response;
  try { response = await ask('create', start.options); } catch (e) { toast(reason(e), true); return; }
  const got = await dialog({ title: 'Name this passkey', form: [{ name: 'name', label: 'Name', value: 'My device', help: 'So that you recognize it later, such as “Phone” or “Key on my keyring”.', max: 60 }], run: v => api('POST', 'me/passkeys', { ceremony: start.ceremony, response, name: v.name }) });
  if (got) { await keep(got.recovery_codes); refresh(); }
}

async function addApp() {
  const s = await attempt(() => api('POST', 'me/totp'));
  if (!s) return;
  const got = await dialog({ title: 'Add an authenticator app', body: [h('ol', {}, h('li', {}, 'Scan this code with an authenticator app.'), h('li', {}, 'Enter the six digits it shows.')), s.qr && h('img', { class: 'qr', src: s.qr, alt: 'Code to scan. The key below it says the same.' }), h('p', { class: 'small' }, 'Or type this key into the app: ', h('code', { class: 'key' }, s.key))],
    form: [{ name: 'code', label: 'Six digits from the app', required: true, autocomplete: 'one-time-code' }, { name: 'name', label: 'Name', value: 'Authenticator app', max: 60 }], submit: 'Confirm', run: v => api('POST', 'me/totp/confirm', v) });
  if (got) { await keep(got.recovery_codes); refresh(); }
}

async function signin() {
  const f = me.factors, [{ items: ids }, { items: providers }] = await Promise.all([get('me/identities'), get('me/connections')]);
  const connect = providers.filter(x => !ids.some(i => i.connection_id === x.id));
  return [parts('signin'),
    panel('Passkeys', h('p', {}, 'A passkey signs you in with your fingerprint, face, screen lock or a security key. Nobody can steal it with a false page.'),
      table([['Name', x => x.name], ['Kind', x => x.synced ? 'Synced between your devices' : 'Only on one device'], ['Added', x => when(x.created_at)], ['Last used', x => when(x.last_used_at)],
        ['', x => button('Remove', () => sure('Remove this passkey?', 'You can no longer sign in with “' + x.name + '”.', 'Remove', () => api('DELETE', p`me/passkeys/${x.id}`)).then(ok => ok && refresh()), 'danger')]], f.passkeys, 'You have no passkey.', 'Passkeys'),
      window.PublicKeyCredential ? button('Add a passkey', addPasskey, 'primary') : h('p', { class: 'small' }, 'This browser cannot make passkeys.')),
    panel('Password', facts([['State', f.password ? ['Set ', when(f.password_changed_at)] : 'You have none']]), h('div', { class: 'row' },
      button(f.password ? 'Change' : 'Set a password', () => dialog({ title: 'New password', text: 'At least ' + me.min_password + ' characters. All your other sessions end.', form: [{ name: 'password', label: 'New password', type: 'password', required: true, autocomplete: 'new-password' }], run: v => api('PUT', 'me/password', v) }).then(ok => ok && refresh())),
      f.password && f.passkeys.length > 0 && button('Remove', () => sure('Remove your password?', 'Afterwards only your passkeys sign you in.', 'Remove', () => api('DELETE', 'me/password')).then(ok => ok && refresh()), 'danger'))),
    panel('Authenticator app', table([['Name', x => x.name], ['Added', x => when(x.created_at)], ['', x => button('Remove', () => sure('Remove this app?', 'Its codes no longer work.', 'Remove', () => api('DELETE', p`me/totp/${x.id}`)).then(ok => ok && refresh()), 'danger')]], f.totps, 'You have none.', 'Authenticator apps'), button('Add an app', addApp)),
    panel('Recovery codes', h('p', {}, f.recovery_codes_left ? 'You have ' + f.recovery_codes_left + ' codes left.' : 'You have no codes. They are your way back if you lose your devices.'),
      button('Make new codes', () => sure('Make new recovery codes?', 'The old ones stop working.', 'Make new codes', () => api('POST', 'me/recovery-codes')).then(v => v && keep(v.recovery_codes).then(refresh)))),
    ids.length + connect.length > 0 && panel('Accounts elsewhere', table([['Provider', x => x.connection], ['Account', x => x.subject], ['Last used', x => when(x.last_login_at)], ['', x => button('Disconnect', () => sure('Disconnect this account?', 'You can no longer sign in through ' + x.connection + '.', 'Disconnect', () => api('DELETE', p`me/identities/${x.connection_id}`)).then(ok => ok && refresh()), 'danger')]], ids, 'You have connected none.', 'Accounts elsewhere'),
      h('div', { class: 'row' }, connect.map(x => button('Connect ' + x.name, () => attempt(async () => {
        const r = await fetch(base + '/login/link/' + encodeURIComponent(x.slug), { method: 'POST' }), v = await r.json();
        if (r.ok) location.href = v.location;
        else if (v.code === 'step_up_required') await stepUp({ message: v.detail, required: f.passkeys.length + f.totps.length ? [1] : [] });
        else throw wrong(v.detail);
      }))))),
  ];
}

/** Sessions of someone. end(id) ends one. */
export const sessions = (list, end) => table([
  ['Device', s => [s.user_agent || 'unknown', s.id === me.session?.id && [' ', tag('this one', 'good')]]], ['Address', s => s.ip], ['Signed in', s => when(s.auth_time)], ['Last seen', s => when(s.last_seen_at)],
  ['Methods', s => s.amr.map(a => tag(a))], ['', s => button('End', () => attempt(() => end(s.id), 'The session has ended.').then(refresh), 'danger')]], list, 'There are no sessions.', 'Sessions');

async function mySessions() {
  return [parts('sessions'), sessions((await get('me/sessions')).items, id => api('DELETE', p`me/sessions/${id}`)),
    button('End all others', () => sure('End all other sessions?', 'Every other browser and every application is signed out.', 'End them', () => api('DELETE', 'me/sessions')).then(ok => ok && refresh()), 'danger')];
}

export const requestTable = (list, actions, none) => table([
  ['Who', r => r.requester], ['What', r => r.kind === 'operation' ? [code(r.action), ' on ', r.object_type + ':' + r.object_id] : [r.kind === 'emergency' && [tag('emergency', 'bad'), ' '], r.role, ' for ', scopeText({ type: r.object_type, id: r.object_id })]],
  ['How long', r => r.minutes ? r.minutes + ' min' : '–'], ['Reason', r => r.reason], ['State', r => [tag(r.state, tone(r.state)), r.state === 'pending' && ' ' + r.approvals + ' of ' + r.needed]], ['Until', r => when(r.expires_at)], ['', r => h('div', { class: 'row' }, actions(r))]], list, none, 'Requests');

const scopeField = value => ({ name: 'scope', label: 'Where', value: value ?? 'tenant', help: '“tenant” for everything, or an object such as application:ID or group:ID.', required: true });
export function readScope(s) {
  if (s === 'tenant') return { type: 'tenant', id: me.tenant.id };
  const i = s.indexOf(':');
  if (i < 1) throw wrong('Write the place as type:id, or “tenant”.');
  return { type: s.slice(0, i), id: s.slice(i + 1) };
}

async function access() {
  const [roles, reqs, dels] = await Promise.all([get('me/roles'), get('me/requests'), get('me/delegations')]);
  const ask = emergency => {
    const list = roles.items.filter(r => emergency ? r.settings.emergency : r.settings.requestable);
    return dialog({ title: emergency ? 'Emergency access' : 'Ask for access', text: emergency ? 'You get the role at once. The administrators are told, and someone will look at what you did.' : 'You hold the role for a limited time once it is approved.', danger: emergency, submit: emergency ? 'Take it' : 'Ask',
      form: [{ name: 'role', label: 'Role', type: 'select', options: list.map(r => ({ value: r.name, label: r.name + (r.description ? ' – ' + r.description : '') })) }, scopeField(), { name: 'minutes', label: 'Minutes', type: 'number', min: 1, value: 60 }, { name: 'reason', label: 'Why do you need it?', type: 'textarea', rows: 3, required: true }],
      run: v => api('POST', 'me/requests', { kind: emergency ? 'emergency' : 'role', role: v.role, object: readScope(v.scope), minutes: v.minutes, reason: v.reason }) }).then(ok => ok && refresh());
  };
  const delegate = () => dialog({ title: 'Let someone act for you', text: 'They can use the part of your rights that you name, until it ends. Without a person you get a token that does the same for whoever holds it.', submit: 'Delegate',
    form: [{ name: 'delegatee_id', label: 'Person (optional)', type: 'user' }, { name: 'actions', label: 'Actions', type: 'lines', required: true, placeholder: 'read' }, { name: 'object_type', label: 'Type of object', required: true, placeholder: 'docs.document' }, { name: 'object_id', label: 'Its ID, or * for every one', required: true }, { name: 'expires_at', label: 'Until', type: 'when', required: true }, { name: 'redelegate', label: 'They may pass it on', type: 'check' }, { name: 'reason', label: 'Reason', max: 500 }],
    run: v => api('POST', 'me/delegations', v) }).then(async v => { if (v?.token) await reveal('The token', 'It is not shown again.', v.token); if (v) refresh(); });
  return [parts('access'),
    panel('Your roles', table([['Role', r => r.role], ['Where', r => scopeText(r.scope)]], me.roles, 'You hold no role in the administration.', 'Your roles')),
    panel('Requests', requestTable(reqs.items, r => ['pending', 'approved'].includes(r.state) && button(r.state === 'pending' ? 'Withdraw' : 'Give back', () => attempt(() => api('POST', p`requests/${r.id}/end`)).then(refresh)), 'You have not asked for anything.'),
      h('div', { class: 'row' }, roles.items.some(r => r.settings.requestable) && button('Ask for access', () => ask(false)), roles.items.some(r => r.settings.emergency) && can('tenant:emergency.use') && button('Emergency access', () => ask(true), 'danger'))),
    panel('Delegations', delegations(dels.items, d => api('DELETE', p`me/delegations/${d.id}`), d => d.delegator_id === me.user.id), button('Delegate', delegate)),
  ];
}

export const delegations = (list, end, mine) => table([['From', d => code(d.delegator_id)], ['To', d => d.delegatee_id ? code(d.delegatee_id) : 'whoever holds the token'], ['Actions', d => d.actions.map(a => tag(a))], ['On', d => d.object_type + ':' + d.object_id], ['Until', d => when(d.expires_at)], ['', d => d.revoked_at ? tag('ended') : mine(d) && button('End', () => attempt(() => end(d), 'The delegation has ended.').then(refresh), 'danger')]], list, 'There are none.', 'Delegations');

async function applications() {
  return [parts('applications'), panel('Applications that may act for you', table([['Name', c => c.name], ['May', c => c.scopes.map(s => tag(s))], ['Since', c => when(c.granted_at)], ['', c => button('Withdraw', () => sure('Withdraw this access?', c.name + ' can no longer act for you, and is asked again next time.', 'Withdraw', () => api('DELETE', p`me/consents/${c.client_id}`)).then(ok => ok && refresh()), 'danger')]], (await get('me/consents')).items, 'You have allowed none.', 'Applications'))];
}

const scopeNames = { admin: 'Manage this organization with all the rights of the account', 'authz.check': 'Ask for decisions', 'authz.write': 'Change relationships', scim: 'Provision users and groups (SCIM)', 'clients.register': 'Register clients' };

/** API tokens at a path such as me/tokens. */
export async function tokens(path) {
  const make = () => dialog({ title: 'New API token', form: [{ name: 'name', label: 'What is it for?', required: true, max: 100 }, { name: 'scopes', label: 'It may', type: 'checks', options: Object.entries(scopeNames).map(([value, label]) => ({ value, label })), value: ['authz.check'] }, { name: 'days', label: 'Days until it expires', type: 'number', min: 1, value: 90 }], submit: 'Make the token', run: v => api('POST', path, v) })
    .then(async t => { if (t) { await reveal('Your new token', 'Copy it now. It is not shown again.', t.token); refresh(); } });
  return panel('API tokens', table([['Name', t => t.name], ['May', t => t.scopes.map(s => tag(s))], ['Expires', t => when(t.expires_at)], ['Last used', t => when(t.last_used_at)], ['', t => button('Revoke', () => sure('Revoke this token?', 'Programs that use “' + t.name + '” stop working.', 'Revoke', () => api('DELETE', path + p`/${t.id}`)).then(ok => ok && refresh()), 'danger')]], (await get(path)).items, 'There are none.', 'API tokens'), button('New token', make));
}

export const events = (path, query, none) => pages(path, query, [['When', r => when(r.at)], ['What', r => code(r.type)], ['Who', r => r.actor], ['On', r => r.target], ['Result', r => tag(r.outcome, tone(r.outcome))], ['Details', r => {
  const d = { ...r.data, ...r.personal };
  return Object.keys(d).length > 0 && h('details', {}, h('summary', {}, 'Show'), h('pre', {}, JSON.stringify(d, null, 2)));
}]], none ?? 'Nothing has happened.', 'Events');

const views = { signin, sessions: mySessions, access, applications, tokens: async () => [parts('tokens'), await tokens('me/tokens')], activity: async () => [parts('activity'), await events('me/activity')] };
export default async function account([part]) {
  return [head('My account'), await (views[part] ?? profile)()];
}
