// Applications: their clients, relationships, decision log, and the policy studio.
import { Problem, api, attempt, base, button, can, canAll, change, code, dialog, empty, facts, get, h, head, link, p, pages, panel, refresh, reveal, sure, table, tabs, tag, toast, tone, tuple, when, wrong } from './core.js';
import { decision } from './access.js';
import { editor } from './editor.js';

const again = ok => ok && refresh();

export default async function applications([slug, part = 'clients', id]) {
  if (!slug) return list();
  const app = await get(p`applications/${slug}`), on = 'application:' + app.id;
  const may = x => can('application:' + x, on);
  const bar = [head(app.name, may('write') && button('Settings', () => settings(app)), canAll('tenant:applications.write') && button('Delete', () => sure('Delete ' + app.name + '?', 'Its clients, policies and relationships are erased. Applications that sign in through it stop working.', 'Delete', () => api('DELETE', p`applications/${app.id}`)).then(ok => { if (ok) location.hash = '#apps'; }), 'danger')),
    h('p', { class: 'small' }, code(app.slug), ' · audience ', code(app.audience)),
    tabs([['Clients', 'apps', slug, 'clients'], ['Policies', 'apps', slug, 'policies'], may('relations.read') && ['Relationships', 'apps', slug, 'relations'], may('decisions.explain') && ['Decisions', 'apps', slug, 'decisions']], part)];
  const view = { clients: id ? client : clients, policies: id ? studio : versions, relations, decisions }[part] ?? clients;
  return [...bar, await view(app, may, id)];
}

const settingsForm = a => [{ name: 'name', label: 'Name', value: a?.name, required: true, max: 100 }, { name: 'audience', label: 'Audience', value: a?.audience, help: 'What access tokens for this application name, usually the address of its API. Empty: made from the short name.' },
  { name: 'require_assignment', label: 'Only people with a role in it may sign in', type: 'check', value: a?.settings.require_assignment }, { name: 'four_eyes', label: 'Someone else must approve policies before they are published', type: 'check', value: a?.settings.four_eyes },
  { name: 'min_aal', label: 'Signing in needs', type: 'select', value: a?.settings.min_aal ?? 0, options: [{ value: 0, label: 'what the organization demands' }, { value: 2, label: 'always a second factor' }] }];
const pack = ({ name, slug, audience, ...s }) => ({ name, ...(slug && { slug }), ...(audience && { audience }), settings: { ...s, min_aal: Number(s.min_aal) } });
const settings = app => dialog({ title: 'Settings of ' + app.name, form: settingsForm(app), run: v => api('PATCH', p`applications/${app.id}`, pack(v)) }).then(again);

async function list() {
  const add = () => dialog({ title: 'New application', submit: 'Create', form: [{ name: 'slug', label: 'Short name', required: true, help: 'Lower-case letters, digits and -. It is part of type names, such as docs.document, and cannot be changed.' }, ...settingsForm()], run: v => api('POST', 'applications', pack(v)) }).then(a => { if (a) location.hash = '#apps/' + a.slug; });
  return [head('Applications', canAll('tenant:applications.write') && button('New application', add, 'primary')),
    table([['Name', a => link(a.name, 'apps', a.slug)], ['Short name', a => code(a.slug)], ['Audience', a => code(a.audience)], ['Policies', a => a.active_version ? tag('version ' + a.active_version, 'good') : tag('none')]], (await get('applications')).items, 'There are no applications you may see.', 'Applications')];
}

// ------------------------------------------------------------------ clients

const presets = {
  web: { label: 'Website with a server', auth: 'client_secret_basic', grants: ['authorization_code', 'refresh_token'], scopes: ['openid', 'profile', 'email', 'offline_access', 'authz.check', 'authz.write'] },
  spa: { label: 'Browser or mobile app without a server', auth: 'none', grants: ['authorization_code', 'refresh_token'], scopes: ['openid', 'profile', 'email', 'offline_access'] },
  device: { label: 'Television or command line', auth: 'none', grants: ['urn:ietf:params:oauth:grant-type:device_code', 'refresh_token'], scopes: ['openid', 'profile', 'offline_access'] },
  service: { label: 'Program that acts for itself', auth: 'client_secret_basic', grants: ['client_credentials'], scopes: ['authz.check', 'authz.write'] },
  agent: { label: 'Agent that decides beside the application', auth: 'client_secret_basic', grants: ['client_credentials'], scopes: ['authz.check', 'authz.sync'] },
};

async function clients(app, may) {
  const add = () => dialog({ title: 'New client', submit: 'Create', form: [{ name: 'client_name', label: 'Name', required: true, max: 100, help: 'People see it when they are asked for consent.' }, { name: 'preset', label: 'Kind', type: 'select', options: Object.entries(presets).map(([value, x]) => ({ value, label: x.label })) },
    { name: 'redirect_uris', label: 'Addresses to return to after signing in', type: 'lines', help: 'Exact addresses, one per line.' }],
    run: v => { const x = presets[v.preset]; return api('POST', p`applications/${app.id}/clients`, { client_name: v.client_name, redirect_uris: v.redirect_uris, token_endpoint_auth_method: x.auth, grant_types: x.grants, scopes: x.scopes }); } })
    .then(async c => { if (c?.client_secret) await reveal('The client secret', 'Copy it now. It is not shown again. The client ID is ' + c.client_id + '.', c.client_secret); if (c) location.hash = '#apps/' + app.slug + '/clients/' + c.client_id; });
  const { items } = await get(p`applications/${app.id}/clients`);
  return [table([['Name', c => link(c.settings.client_name, 'apps', app.slug, 'clients', c.client_id)], ['Client ID', c => code(c.client_id)], ['Proves itself with', c => c.settings.token_endpoint_auth_method], ['Grants', c => c.settings.grant_types.map(g => tag(g.replace('urn:ietf:params:oauth:grant-type:', '')))], ['State', c => c.enabled ? tag('on', 'good') : tag('off', 'bad')]], items, 'No clients. A client is what signs people in or asks for decisions for this application.', 'Clients'),
    may('clients.write') && button('New client', add, 'primary'),
    panel('For its developers', facts([['Issuer', code(base)], ['Discovery', h('a', { href: base + '/.well-known/openid-configuration' }, 'openid-configuration')], ['API', h('a', { href: base + '/api/v1/openapi.json' }, 'openapi.json')]]))];
}

async function client(app, may, id) {
  const at = p`applications/${app.id}/clients/${id}`, c = await get(at), s = c.settings;
  const edit = () => dialog({ title: 'Settings of ' + s.client_name, wide: true, text: 'Everything a client can be set to, as in the API. See the documentation for each name.', form: [{ name: 'settings', label: 'Settings', type: 'json', rows: 22, value: s }], run: v => api('PATCH', at, { settings: change(s, v.settings) }) }).then(again);
  return [h('h2', {}, s.client_name, ' ', c.enabled ? tag('on', 'good') : tag('off', 'bad')),
    panel('', facts([['Client ID', code(c.client_id)], c.service_account_id && ['Service account', link(c.service_account_id, 'users', c.service_account_id)], ['Proves itself with', s.token_endpoint_auth_method], ['Grants', s.grant_types.map(g => tag(g))], ['Scopes', s.scopes.map(g => tag(g))],
      s.redirect_uris && ['Returns to', s.redirect_uris.map(u => h('div', {}, code(u)))], s.post_logout_redirect_uris && ['After signing out', s.post_logout_redirect_uris.map(u => h('div', {}, code(u)))],
      ['Consent page', s.trusted ? 'never' : 'yes'], s.min_aal > 1 && ['Second factor', 'always'], s.bound_tokens && ['Tokens bound by', s.bound_tokens], ['Secrets', c.secrets.length ? c.secrets.map(x => h('div', {}, '…' + x.hint, ' since ', when(x.created_at), x.expires_at && [' until ', when(x.expires_at)])) : 'none']]),
      may('clients.write') && h('div', { class: 'row' }, button('Edit', edit),
        s.token_endpoint_auth_method.startsWith('client_secret') && button('New secret', () => dialog({ title: 'New client secret', text: 'The old secret keeps working for a while, so that you can change it everywhere.', submit: 'Make a new secret', form: [{ name: 'overlap_minutes', label: 'Minutes the old one still works', type: 'number', value: 1440 }], run: v => api('POST', at + '/secret', v) }).then(async v => { if (v) { await reveal('The client secret', 'Copy it now. It is not shown again.', v.client_secret); refresh(); } })),
        button(c.enabled ? 'Switch off' : 'Switch on', () => (c.enabled ? sure('Switch this client off?', 'Its tokens stop working at once.', 'Switch off', () => api('PATCH', at, { enabled: false })) : attempt(() => api('PATCH', at, { enabled: true }))).then(again)),
        button('Delete', () => sure('Delete this client?', 'Whatever uses it stops working.', 'Delete', () => api('DELETE', at)).then(ok => { if (ok) location.hash = '#apps/' + app.slug; }), 'danger')))];
}

// ------------------------------------------------------------------ relationships and decisions

async function relations(app, may, search = '') {
  const [type, ...rest] = search.split(':'), q = search ? { object_type: type, object_id: rest.join(':') } : {};
  const input = h('input', { type: 'search', 'aria-label': 'Object', placeholder: app.slug + '.type:id', value: search });
  const add = () => dialog({ title: 'New relationship', submit: 'Add', form: [{ name: 'object_type', label: 'Type of object', required: true, value: app.slug + '.' }, { name: 'object_id', label: 'Its ID', required: true }, { name: 'relation', label: 'Relation', required: true }, { name: 'user', label: 'Person', type: 'user' }, { name: 'group', label: 'or members of a group', type: 'group' }, { name: 'subject', label: 'or another subject, as type:id#relation', placeholder: 'docs.folder:7' }, { name: 'expires_at', label: 'Until (optional)', type: 'when' }],
    run: v => {
      if ([v.user, v.group, v.subject].filter(Boolean).length !== 1) throw wrong('Name exactly one subject.');
      const m = /^([^:]+):([^#]+)(?:#(.+))?$/.exec(v.subject ?? '');
      if (v.subject && !m) throw wrong('Write the subject as type:id or type:id#relation.');
      const subject = v.user ? { type: 'user', id: v.user } : v.group ? { type: 'group', id: v.group, relation: 'member' } : { type: m[1], id: m[2], relation: m[3] };
      return api('POST', p`applications/${app.id}/relations`, { add: [{ object: { type: v.object_type, id: v.object_id }, relation: v.relation, subject, expires_at: v.expires_at }] });
    } }).then(again);
  return [h('form', { class: 'row', role: 'search', onsubmit: ev => { ev.preventDefault(); location.hash = '#' + ['apps', app.slug, 'relations', input.value.trim()].map(encodeURIComponent).join('/'); } }, input, h('button', {}, 'Search')),
    await pages(p`applications/${app.id}/relations`, q, [['Relationship', t => code(tuple(t))], ['Until', t => t.expires_at ? when(t.expires_at) : 'always'], ['From', t => t.source || 'by hand'], ['', t => h('div', { class: 'row' }, link('Graph', 'explorer', 'graph', t.object.type, t.object.id), may('relations.write') && button('Remove', () => attempt(() => api('POST', p`applications/${app.id}/relations`, { remove: [t] })).then(again), 'danger'))]], 'There are no relationships.', 'Relationships'),
    may('relations.write') && button('New relationship', add, 'primary')];
}

async function decisions(app) {
  return pages(p`applications/${app.id}/decisions`, {}, [['When', d => when(d.at)], ['Who', d => link(d.principal, 'users', d.principal)], ['Wanted to', d => code(d.action)], ['On', d => code(d.object)], ['Answer', d => tag(d.result, tone(d.result))], ['Why', d => d.reason.replaceAll('_', ' ')], ['Version', d => d.policy_version], ['Question', d => d.request && h('details', {}, h('summary', {}, 'Show'), h('pre', {}, JSON.stringify(d.request, null, 2)))]], 'Nothing was logged. Refusals always are; permits if the organization’s settings say so.', 'Decisions');
}

// ------------------------------------------------------------------ policy studio

const starter = slug => ({
  model: { types: { document: { relations: { owner: { subjects: ['user'], implies: ['viewer'] }, viewer: { subjects: ['user', 'group#member'] } }, actions: { read: ['viewer'], write: ['owner'] }, attributes: { confidential: 'bool?' } } }, context: {} },
  policies: '// Relations in the model already allow read and write. Policies add or refuse.\n@id("confidential-needs-second-factor")\n@description("Confidential documents need a sign-in with two factors")\n@obligation("require_aal 2")\npermit (principal, action == Action::"read", resource is document)\nwhen { resource has confidential && resource.confidential };\n',
  scenarios: { users: { ana: {}, ben: {} }, tuples: [slug + '.document:1#owner@user:ana'], tests: [{ name: 'the owner writes', principal: 'ana', action: 'write', resource: { type: slug + '.document', id: '1' }, expect: 'allow' }, { name: 'a stranger does not read', principal: 'ben', action: 'read', resource: { type: slug + '.document', id: '1' }, expect: 'deny' }] },
});

const state = v => v.active ? tag('active', 'good') : tag(v.state, tone(v.state));

async function versions(app, may) {
  const { items } = await get(p`applications/${app.id}/versions`);
  return [table([['Version', v => link('Version ' + v.version, 'apps', app.slug, 'policies', v.version)], ['State', v => [state(v), v.approved_by && [' ', tag('approved', 'good')]]], ['Note', v => v.note], ['Written by', v => v.created_by], ['When', v => when(v.created_at)], ['Published', v => when(v.published_at)]], items, 'There are no policies yet. Until a version is active, every question is refused.', 'Versions'),
    may('policies.write') && h('div', { class: 'row' }, h('a', { class: 'button primary', href: '#apps/' + app.slug + '/policies/new' }, items.length ? 'New version from the active one' : 'Write the first version'))];
}

async function studio(app, may, id) {
  const at = p`applications/${app.id}/versions`, all = (await get(at)).items, isNew = id === 'new';
  let v;
  if (isNew) {
    const from = all.find(x => x.active) ?? all[0];
    v = from ? { ...await get(at + '/' + from.version), note: '' } : { ...starter(app.slug), note: '' };
  } else v = await get(at + p`/${id}`);
  const open = isNew || v.state === 'draft', write = may('policies.write'), n = isNew ? null : v.version;

  const report = h('div', { 'aria-live': 'polite' });
  const parts = {
    policies: editor({ label: 'Policies', text: v.policies ?? '', language: 'cedar', readonly: !open || !write }),
    model: editor({ label: 'Model', text: JSON.stringify(v.model, null, 2), language: 'json', readonly: !open || !write }),
    scenarios: editor({ label: 'Scenarios', text: JSON.stringify(v.scenarios ?? { tests: [] }, null, 2), language: 'json', readonly: !open || !write }),
  };
  const note = h('input', { id: 'note', value: v.note ?? '', maxlength: 500, disabled: !open || !write });
  const read = () => {
    const o = { policies: parts.policies.text, note: note.value };
    for (const k of ['model', 'scenarios']) try { o[k] = JSON.parse(parts[k].text); } catch (x) { throw Object.assign(wrong((k === 'model' ? 'The model' : 'The scenarios') + ' cannot be read: ' + x.message), { part: k }); }
    return o;
  };

  // Checks what is on the screen, also as one types. Only the latest answer counts.
  let turn = 0, timer, dirty = false;
  const verify = async () => {
    const mine = ++turn;
    let f, broken;
    try { f = await api('POST', p`applications/${app.id}/validate`, read()); } catch (x) {
      if (x instanceof Problem && x.status !== 400 && x.status !== 422) throw x;
      broken = x;
    }
    if (mine !== turn) return;
    parts.policies.mark((f?.problems ?? []).filter(x => x.line).map(x => x.line));
    if (broken) { report.replaceChildren(h('p', { class: 'error' }, broken.message)); return; }
    const ok = f.outcomes.filter(o => o.passed).length;
    report.replaceChildren(f.ok ? h('p', { class: 'notice' }, 'This version is sound. ' + ok + ' of ' + f.outcomes.length + ' scenarios pass.') : h('p', { class: 'error' }, 'This version cannot be submitted yet.'),
      f.problems.length ? h('ul', {}, f.problems.map(x => h('li', {}, x.policy && [code(x.policy), ' '], x.line && 'line ' + x.line + ': ', x.message))) : '',
      ...f.outcomes.map(o => h('details', { open: !o.passed }, h('summary', {}, tag(o.passed ? 'pass' : 'fail', o.passed ? 'good' : 'bad'), ' ', o.name), o.problem && h('p', {}, o.problem), decision(o.decision))));
  };
  for (const x of Object.values(parts)) x.onchange = () => { dirty = true; clearTimeout(timer); timer = setTimeout(() => verify().catch(() => {}), 700); };
  // Leaving with unsaved text asks first.
  const leave = ev => { if (dirty && report.isConnected) ev.preventDefault(); else if (!report.isConnected) removeEventListener('beforeunload', leave); };
  addEventListener('beforeunload', leave);

  const save = () => attempt(async () => { const r = isNew ? await api('POST', at, read()) : await api('PUT', at + '/' + n, read()); dirty = false; toast('Version ' + r.version + ' is saved.'); return r; });
  const saveAnd = async then => { const r = !dirty && !isNew ? v : await save(); if (r) { if (then && !await attempt(() => then(r.version))) return; const to = '#apps/' + app.slug + '/policies/' + r.version; if (location.hash === to) refresh(); else location.hash = to; } };
  const act = (name, text) => attempt(() => api('POST', at + '/' + n + '/' + name), text).then(again);

  let now = 'policies';
  const holder = h('div', {}), bar = h('div', { class: 'tabs', role: 'tablist', 'aria-label': 'Parts of the version' });
  const names = { policies: 'Policies', model: 'Model', scenarios: 'Scenarios' };
  const pick = k => { now = k; holder.replaceChildren(parts[k].el); parts[k].fit(); bar.replaceChildren(...Object.keys(names).map(x => h('button', { type: 'button', role: 'tab', class: 'tab', 'aria-selected': String(x === now), tabindex: x === now ? 0 : -1, onclick: () => pick(x), onkeydown: ev => {
    const ks = Object.keys(names), i = ks.indexOf(now) + ({ ArrowRight: 1, ArrowLeft: -1 }[ev.key] ?? 0);
    if (ev.key.startsWith('Arrow') && ks[i]) { pick(ks[i]); bar.querySelector('[aria-selected=true]').focus(); }
  } }, names[x]))); };
  pick('policies');
  setTimeout(() => verify().catch(() => {}));

  const others = all.filter(x => x.version !== n), right = h('div', {});
  const compare = h('select', { 'aria-label': 'Compare with', onchange: () => attempt(async () => { right.replaceChildren(compare.value ? difference(await get(at + '/' + n + '/compare', { with: compare.value })) : ''); }) }, h('option', { value: '' }, 'Compare with …'), others.map(x => h('option', { value: x.version }, 'version ' + x.version + (x.active ? ' (active)' : ''))));
  return [h('div', { class: 'head' }, h('h2', {}, isNew ? 'New version' : ['Version ' + n, ' ', state(v), v.approved_by && [' ', tag('approved by ' + v.approved_by, 'good')]]),
    open && write && button('Save the draft', () => saveAnd()),
    open && write && button('Submit for review', () => saveAnd(x => api('POST', at + '/' + x + '/submit')), 'primary'),
    v.state === 'review' && may('policies.approve') && !v.approved_by && button('Approve', () => act('approve', 'The version is approved.')),
    !open && !v.active && may('policies.publish') && button(v.state === 'published' ? 'Go back to this version' : 'Publish', () => sure(v.state === 'published' ? 'Go back to version ' + n + '?' : 'Publish version ' + n + '?', 'From now on every question about ' + app.name + ' is answered by it. You can go back to an older version at any time.', 'Publish', () => api('POST', at + '/' + n + '/activate')).then(again), 'primary'),
    !isNew && ['draft', 'review'].includes(v.state) && write && button(v.state === 'draft' ? 'Discard' : 'Reject', () => sure('Remove version ' + n + '?', 'It cannot be brought back.', 'Remove', () => api('DELETE', at + '/' + n)).then(ok => { if (ok) { dirty = false; location.hash = '#apps/' + app.slug + '/policies'; } }), 'danger')),
    h('label', { for: 'note' }, 'What changed and why'), note,
    h('div', { class: 'studio' }, h('div', {}, bar, holder), h('section', { 'aria-label': 'Result of the check' }, h('h2', {}, 'Check'), report)),
    !isNew && panel('Before you publish', h('div', { class: 'row' }, others.length > 0 && compare, may('decisions.explain') && !v.active && button('Show the effect on real questions', () => attempt(async () => right.replaceChildren(effect(await get(at + '/' + n + '/impact')))))), right)];
}

function difference(d) {
  const text = (list, cls, sign) => list?.map(x => h('pre', { class: cls }, (x.text ?? x).split('\n').map(l => sign + ' ' + l).join('\n')));
  if (!d.added?.length && !d.removed?.length && !d.changed?.length && !d.model?.length) return empty('There is no difference.');
  return h('div', {}, d.model?.length > 0 && [h('h3', {}, 'Model'), h('ul', {}, d.model.map(x => h('li', {}, x)))], d.added?.length > 0 && [h('h3', {}, 'New policies'), text(d.added, 'diff-add', '+')], d.removed?.length > 0 && [h('h3', {}, 'Removed policies'), text(d.removed, 'diff-del', '-')],
    d.changed?.length > 0 && [h('h3', {}, 'Changed policies'), d.changed.map(([a, b]) => [text([a], 'diff-del', '-'), text([b], 'diff-add', '+')])]);
}

const effect = i => h('div', {}, h('p', {}, i.compared + ' recorded questions were asked again. ' + (i.changes?.length ?? 0) + ' would be answered differently.' + (i.skipped ? ' ' + i.skipped + ' could not be compared.' : '')), i.note && h('p', { class: 'small' }, i.note),
  i.changes?.length > 0 && table([['Who', c => c.principal], ['Wanted to', c => code(c.action)], ['On', c => code(c.resource)], ['Now', c => tag(c.before, tone(c.before))], ['Then', c => tag(c.after, tone(c.after))], ['Why', c => c.reason.replaceAll('_', ' ')]], i.changes, '', 'Changes'));
