// The organization's settings, identity providers, webhooks, keys, audit log, and the platform's tenants.
import { api, attempt, base, button, canAll, change, code, dialog, fields, get, h, head, me, p, panel, refresh, reveal, sure, table, tag, toast, tone, when, wrong } from './core.js';
import { events } from './account.js';

const again = ok => ok && refresh();

export async function organization() {
  const [t, ds] = await Promise.all([get('tenant'), get('domains')]), s = t.settings, write = canAll('tenant:settings.write');
  const get2 = path => path.split('.').reduce((o, k) => o?.[k], s);
  const group = (title, list) => ({ title, f: fields(list.map(([name, label, type, more]) => ({ name, label, type, value: get2(name), ...more }))) });
  const parts = [
    group('General', [['timezone', 'Time zone for policies', undefined, { placeholder: 'Europe/Berlin', help: 'Empty means UTC.' }], ['branding.color', 'Color of buttons', 'text', { placeholder: '#1f4d8f' }], ['branding.logo_url', 'Address of the logo', 'url'], ['branding.support', 'Whom to ask for help', undefined, { help: 'Shown on the sign-in pages.', max: 200 }]]),
    group('Signing in', [['login.mfa', 'Second factor', 'select', { options: [{ value: '', label: 'for everyone who administers something' }, { value: 'all', label: 'for everybody' }, { value: 'optional', label: 'only for those who set one up' }] }], ['login.no_password', 'No passwords: people sign in with passkeys or through a provider', 'check'], ['login.email_code', 'People can sign in with a code sent by email', 'check'], ['login.sms_code', 'Codes by text message as a second factor, for those who have no other', 'check', { help: 'Text messages can be intercepted. Prefer passkeys and authenticator apps.' }], ['login.sign_up', 'Anybody can create an account', 'check'],
      ['login.risk', 'When a sign-in looks unusual', 'select', { options: [{ value: '', label: 'record it' }, { value: 'step_up', label: 'ask for more proof' }, { value: 'block', label: 'ask for more proof, and refuse the most unusual' }] }]]),
    group('Passwords', [['password.min_length', 'Shortest length', 'number', { help: '0 means 15, or 8 for people with a second factor.' }], ['password.max_age_days', 'Must be changed after so many days', 'number', { help: '0 means never, which is what NIST SP 800-63B recommends.' }], ['password.blocked', 'Words that passwords must not contain', 'lines']]),
    group('Sessions', [['session.idle_minutes', 'End after so many minutes without use', 'number', { help: '0 means the default.' }], ['session.max_hours', 'End after so many hours in any case', 'number', { help: '0 means the default.' }], ['session.max_concurrent', 'Sessions one person may have at a time', 'number', { help: '0 means any number; otherwise the oldest ends.' }]]),
    group('Records', [['decisions.log_permits', 'Log permits too, not only refusals', 'check'], ['decisions.log_inputs', 'Keep the questions, so that new policies can be tried on them', 'check', { help: 'Questions can contain personal data.' }], ['decisions.retention_days', 'Days to keep decisions', 'number', { help: '0 means the default.' }], ['governance.stale_days', 'Access counts as unused after so many days', 'number', { help: '0 means 90.' }]]),
  ];
  const name = fields([{ name: 'name', label: 'Name of the organization', value: t.name, required: true, max: 200 }]);
  const save = async ev => {
    ev.preventDefault();
    await attempt(async () => {
      const settings = {};
      for (const x of parts) for (const [k, v] of Object.entries(await x.f.read())) {
        const [a, b] = k.split('.');
        if (b) (settings[a] ??= {})[b] = v; else settings[a] = v;
      }
      await api('PATCH', 'tenant', { ...await name.read(), settings });
    }, 'The settings are saved.');
  };
  const addDomain = () => dialog({ title: 'Add a host name', form: [{ name: 'host', label: 'Host name', required: true, placeholder: 'login.example.com' }], submit: 'Add', run: v => api('POST', 'domains', v) }).then(again);
  return [head('Organization'), h('form', { onsubmit: save }, h('fieldset', { class: 'plain', disabled: !write }, panel('', name.el), parts.map(x => panel(x.title, x.f.el)), write && h('button', { class: 'primary' }, 'Save'))),
    panel('Host names', h('p', {}, 'People can reach this organization under your own host name. Passkeys belong to the host name where they were made.'),
      table([['Host', d => code(d.host)], ['State', d => d.verified_at ? tag('verified', 'good') : [tag('waiting', 'warn'), h('p', { class: 'small' }, 'Publish this TXT record, then verify: ', code('_wardreeve-challenge.' + d.host), ' ', code(d.token))]],
        ['', d => write && h('div', { class: 'row' }, !d.verified_at && button('Verify', () => attempt(() => api('POST', p`domains/${d.host}/verify`), 'The host name is verified.').then(again)), button('Remove', () => sure('Remove ' + d.host + '?', 'Passkeys that were made there stop working.', 'Remove', () => api('DELETE', p`domains/${d.host}`)).then(again), 'danger'))]], ds.items, 'Only the address of this server.', 'Host names'),
      write && button('Add a host name', addDomain)),
    canAll('tenant:export') && panel('Export', h('p', {}, 'Everything about the organization except secrets, as one JSON object per line.'), button('Export', () => attempt(download)))];
}

async function download() {
  const r = await fetch(base + '/api/v1/export', { headers: { 'X-Requested-With': 'fetch' } });
  if (!r.ok) throw Object.assign(wrong((await r.json()).detail), { code: 'x' });
  const a = h('a', { href: URL.createObjectURL(await r.blob()), download: me.tenant.slug + '.jsonl' });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}

// ------------------------------------------------------------------ identity providers

const guides = {
  oidc: { label: 'OpenID Connect: Entra ID, Okta, Google, Keycloak …', settings: { issuer: 'https://login.microsoftonline.com/TENANT-ID/v2.0', client_id: '', scopes: ['openid', 'profile', 'email'], domains: ['example.com'] } },
  github: { label: 'GitHub', settings: { client_id: '' } },
  ldap: { label: 'LDAP or Active Directory', settings: { domains: ['example.com'], ldap: { url: 'ldaps://dc.example.com', bind_dn: 'cn=wardreeve,ou=services,dc=example,dc=com', base_dn: 'dc=example,dc=com', filter: '(sAMAccountName={login})', id: 'objectGUID', username: 'sAMAccountName', nested: true } } },
};

export async function connections() {
  const { items } = await get('connections'), write = canAll('tenant:connections.write');
  const edit = (c, kind) => dialog({ title: c ? 'Edit ' + c.name : 'New identity provider', wide: true, form: [!c && { name: 'slug', label: 'Short name', required: true, help: 'Part of the address the provider returns to; it cannot be changed.' }, { name: 'name', label: 'Name on the button', value: c?.name, required: true, max: 100 },
    { name: 'settings', label: 'Settings', type: 'json', rows: 14, value: c?.settings ?? guides[kind].settings }, { name: 'secret', label: kind === 'ldap' ? 'Password of the account for searching' : 'Client secret', type: 'password', autocomplete: 'new-password', help: c?.has_secret && 'Empty keeps the present one.' }, { name: 'enabled', label: 'People can use it', type: 'check', value: c?.enabled ?? true }],
    run: v => {
      if (!v.secret) delete v.secret;
      if (!c) return api('POST', 'connections', { ...v, kind });
      return api('PATCH', p`connections/${c.id}`, { ...v, settings: change(c.settings, v.settings) });
    } }).then(again);
  const add = () => dialog({ title: 'New identity provider', submit: 'Next', form: [{ name: 'kind', label: 'Kind', type: 'select', options: Object.entries(guides).map(([value, g]) => ({ value, label: g.label })) }], run: v => v }).then(v => v && edit(null, v.kind));
  const test = c => dialog({ title: 'Look someone up', text: 'This shows what the directory says about a person, without a password.', submit: 'Look up', form: [{ name: 'login', label: 'Username or email', required: true }], run: v => api('POST', p`connections/${c.id}/test`, v) }).then(r => r && dialog({ title: r.username || r.subject, submit: 'Close', body: h('pre', {}, JSON.stringify(r, null, 2)) }));
  return [head('Identity providers', write && button('Add a provider', add, 'primary')), h('p', {}, 'People can sign in with accounts they have elsewhere. An existing account is joined by its email address only if the provider has confirmed the address, speaks for its domain, and the account administers nothing.'),
    table([['Name', c => [h('strong', {}, c.name), ' ', c.enabled ? tag('on', 'good') : tag('off')]], ['Kind', c => c.kind], ['For', c => c.settings.domains?.map(d => tag(d))], ['Returns to', c => c.callback_url && code(c.callback_url)],
      ['', c => write && h('div', { class: 'row' }, button('Edit', () => edit(c, c.kind)), c.kind === 'ldap' && button('Test', () => test(c)), button('Remove', () => sure('Remove ' + c.name + '?', 'People can no longer sign in through it. Their accounts stay.', 'Remove', () => api('DELETE', p`connections/${c.id}`)).then(again), 'danger'))]], items, 'There are none.', 'Identity providers')];
}

// ------------------------------------------------------------------ webhooks, keys, audit

export async function webhooks() {
  const [hs, ds] = await Promise.all([get('webhooks'), get('deliveries')]);
  const form = w => [{ name: 'url', label: 'Address', value: w?.url, required: true, placeholder: 'https://example.com/hooks' }, { name: 'events', label: 'Events', type: 'lines', value: w?.events ?? ['*'], help: 'Beginnings of event names, one per line, such as user. or role. – or * for all.' }, { name: 'enabled', label: 'On', type: 'check', value: w?.enabled ?? true }];
  return [head('Webhooks', button('New webhook', () => dialog({ title: 'New webhook', form: form(), submit: 'Create', run: v => api('POST', 'webhooks', v) }).then(async w => { if (w) { await reveal('The signing secret', 'Your receiver needs it to check where messages come from. It is not shown again.', w.secret); refresh(); } }), 'primary')),
    table([['Address', w => code(w.url)], ['Events', w => w.events.map(x => tag(x))], ['State', w => !w.enabled ? tag('off') : w.failing ? tag(w.failing + ' waiting after failures', 'bad') : tag('on', 'good')], ['', w => h('div', { class: 'row' }, button('Edit', () => dialog({ title: 'Edit webhook', form: form(w), run: v => api('PUT', p`webhooks/${w.id}`, v) }).then(again)), button('Remove', () => sure('Remove this webhook?', 'Messages that were not delivered yet are dropped.', 'Remove', () => api('DELETE', p`webhooks/${w.id}`)).then(again), 'danger'))]], hs.items, 'There are none.', 'Webhooks'),
    panel('Not delivered', table([['Since', d => when(d.created_at)], ['Kind', d => d.kind], ['To', d => d.target], ['Attempts', d => d.attempts], ['Last problem', d => d.error], ['Next', d => d.given_up ? tag('given up', 'bad') : when(d.next_at)]], ds.items, 'Everything has arrived.', 'Deliveries'))];
}

export async function keys() {
  const { items } = await get('keys'), write = canAll('tenant:keys.write');
  return [head('Signing keys', write && [...new Set(items.map(k => k.alg))].map(alg => button('Rotate ' + alg, () => sure('Switch to the next ' + alg + ' key?', 'New tokens are signed with it. The old key still verifies until the last token it signed has expired.', 'Rotate', () => api('POST', 'keys/rotate', { alg })).then(again)))),
    h('p', {}, 'Keys are rotated by themselves. The next key is published long before it is used, so that applications know it in time.'),
    table([['Key', k => code(k.id)], ['Algorithm', k => k.alg], ['State', k => tag(k.state, tone(k.state))], ['Made', k => when(k.created_at)], ['In use since', k => when(k.activated_at)], ['Retired', k => when(k.retired_at)], ['', k => write && button('Withdraw', () => sure('Withdraw this key?', 'Do this only if it has leaked. Tokens signed with it stop working, and people may have to sign in again.', 'Withdraw', () => api('DELETE', p`keys/${k.id}`)).then(again), 'danger')]], items, '', 'Keys')];
}

export async function audit([type = '', actor = '', target = '']) {
  const f = fields([{ name: 'type', label: 'Event', value: type, placeholder: 'login. or role.saved' }, { name: 'actor', label: 'Who', value: actor, placeholder: 'user:ID' }, { name: 'target', label: 'On', value: target, placeholder: 'user:ID' }]);
  const check = () => attempt(async () => {
    const r = await api('POST', 'audit/verify', {}), c = await get('audit/checkpoint');
    await dialog({ title: r.ok ? 'The log is whole' : 'The log was changed', submit: 'Close', body: [h('p', { class: r.ok ? 'notice' : 'error' }, r.ok ? r.events + ' events under ' + r.seals + ' seals were checked.' : r.problem), h('p', {}, 'Keep this checkpoint outside of Wardreeve. Checked against it, not even an administrator of the database can shorten the log unnoticed.'), h('pre', {}, JSON.stringify(c, null, 2))] });
  });
  return [head('Audit log', button('Verify', check)),
    h('form', { class: 'panel cols', onsubmit: async ev => { ev.preventDefault(); const v = await f.read(); location.hash = '#audit/' + [v.type, v.actor, v.target].map(encodeURIComponent).join('/'); } }, f.el.map(x => h('div', {}, x)), h('div', {}, h('button', { class: 'wide' }, 'Search'))),
    await events('audit', { type, actor, target }, 'No event matches.')];
}

export async function tenants() {
  const add = () => dialog({ title: 'New tenant', submit: 'Create', form: [{ name: 'slug', label: 'Short name', required: true, help: 'Part of its address; it cannot be changed.' }, { name: 'name', label: 'Name', required: true, max: 200 }, { name: 'username', label: 'Username of its owner', required: true }, { name: 'email', label: 'Email of its owner', type: 'email' }],
    run: v => api('POST', 'tenants', { slug: v.slug, name: v.name, owner: { username: v.username, ...(v.email && { email: v.email }) } }) }).then(async t => { if (t?.link) await reveal('The invitation', 'Give this link to the owner of ' + t.name + '. It works once.', t.link); if (t) { toast(t.name + ' was created.'); refresh(); } });
  const set = (t, status) => api('PUT', p`tenants/${t.id}/status`, { status });
  return [head('Tenants', canAll('tenant:settings.write') && button('New tenant', add, 'primary')), h('p', {}, 'Each tenant has its own people, applications, policies and keys. Administrators here cannot see into them.'),
    table([['Name', t => t.name], ['Short name', t => code(t.slug)], ['State', t => tag(t.status, tone(t.status))], ['Created', t => when(t.created_at)], ['', t => t.slug !== me.tenant.slug && canAll('tenant:settings.write') && (t.status === 'active' ? button('Suspend', () => sure('Suspend ' + t.name + '?', 'Nobody can sign in or be authorized there until you resume it.', 'Suspend', () => set(t, 'suspended')).then(again), 'danger') : button('Resume', () => attempt(() => set(t, 'active')).then(again)))]], (await get('tenants')).items, '', 'Tenants')];
}
