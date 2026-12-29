// Users, service accounts and groups.
import { api, attempt, button, can, canAll, code, dialog, facts, filter, get, h, head, link, p, pages, panel, refresh, reveal, scopeText, sure, table, tag, tone, tuple, when } from './core.js';
import { delegations, sessions, tokens } from './account.js';

const again = ok => ok && refresh();
const userForm = (u, service) => [
  { name: 'username', label: 'Username', value: u?.username, required: true, max: 128 },
  { name: 'name', label: service ? 'What is it for?' : 'Name', value: u?.name, max: 200 },
  !service && { name: 'email', label: 'Email', type: 'email', value: u?.email },
  !service && { name: 'phone', label: 'Phone', value: u?.phone, placeholder: '+4930123456' },
  { name: 'attributes', label: 'Attributes', type: 'json', rows: 4, value: u?.attributes ?? {}, empty: {}, help: 'Facts that policies can use, such as {"department": "sales", "clearance": 2}.' },
];
const clean = v => { for (const k of ['email', 'phone']) if (v[k] === '') v[k] = null; return v; };

export async function users([id, search]) {
  if (id && id !== 'search') return user(id);
  return people('human', 'Users', search);
}
export const services = async ([, search]) => people('service', 'Service accounts', search);

async function people(kind, title, search) {
  const service = kind === 'service', place = service ? 'services' : 'users';
  const add = () => dialog({ title: service ? 'New service account' : 'New user', submit: 'Create', form: [...userForm(null, service), !service && { name: 'invite', label: 'Invite them to choose how they sign in', type: 'check', value: true }],
    run: ({ invite, ...v }) => { clean(v); if (!v.email) delete v.email; if (!v.phone) delete v.phone; return api('POST', 'users', { ...v, kind, status: invite ? 'invited' : 'active' }); } })
    .then(async u => { if (u?.link) await reveal('The invitation', 'Give this link to ' + u.username + '. It works once, for three days.', u.link); if (u) location.hash = '#users/' + u.id; });
  return [head(title, can('tenant:users.write') && button(service ? 'New service account' : 'New user', add, 'primary')),
    service && h('p', {}, 'Programs that act for themselves. Clients with the client_credentials grant have one of their own.'),
    filter(service ? 'Search' : 'Search by username, name or email', search, place, 'search'),
    await pages('users', { search, kind }, [['Username', u => link(u.username, 'users', u.id)], ['Name', u => u.name], !service && ['Email', u => u.email], ['Status', u => tag(u.status, tone(u.status))], ['Last sign-in', u => when(u.last_login_at)]].filter(Boolean), search ? 'Nobody matches.' : undefined, title)];
}

async function user(id) {
  const u = await get(p`users/${id}`), write = can('tenant:users.write'), service = u.kind === 'service', from = u.managed_by === 'scim';
  const [f, ses, acc, del] = await Promise.all([service ? null : get(p`users/${id}/factors`), get(p`users/${id}/sessions`), can('tenant:access.read') ? get(p`users/${id}/access`) : null, can('tenant:access.read') ? get(p`users/${id}/delegations`) : null]);
  const patch = (v, done) => attempt(() => api('PATCH', p`users/${id}`, v), done).then(again);
  const secondary = acc && acc.relations.filter(t => !t.relation.startsWith('role.'));
  return [head([u.username, ' ', tag(u.status, tone(u.status))],
    write && button('Edit', () => dialog({ title: 'Edit ' + u.username, form: userForm(u, service), run: v => api('PATCH', p`users/${id}`, clean(v)) }).then(again)),
    write && (u.status === 'suspended' ? button('Activate', () => patch({ status: 'active' }, 'The account is active.')) : button('Suspend', () => sure('Suspend ' + u.username + '?', 'All sessions and tokens end at once. The account and its access stay until you activate it again.', 'Suspend', () => api('PATCH', p`users/${id}`, { status: 'suspended' })).then(again), 'danger')),
    write && button('Delete', () => sure('Delete ' + u.username + '?', 'The account, its access and its personal data are erased for good.', 'Delete', () => api('DELETE', p`users/${id}`)).then(ok => { if (ok) location.hash = service ? '#services' : '#users'; }), 'danger')),
    from && h('p', { class: 'notice' }, 'This account is kept up to date by your directory (SCIM). Changes here may be overwritten.'),
    panel('', facts([['Name', u.name], !service && ['Email', u.email && [u.email, ' ', tag(u.email_verified ? 'confirmed' : 'not confirmed', u.email_verified ? 'good' : 'warn')]], !service && ['Phone', u.phone], ['Created', when(u.created_at)], ['Last sign-in', when(u.last_login_at)], u.external_id && ['External ID', u.external_id], ['ID', code(u.id)], ['Attributes', Object.keys(u.attributes ?? {}).length > 0 && h('pre', {}, JSON.stringify(u.attributes, null, 2))]])),
    f && panel('Sign-in', facts([['Passkeys', f.passkeys.length ? f.passkeys.map(k => tag(k.name)) : 'none'], ['Password', f.password ? ['set ', when(f.password_changed_at), f.must_change && [' ', tag('temporary', 'warn')]] : 'none'], ['Authenticator apps', f.totps.length], ['Recovery codes left', f.recovery_codes_left]]),
      write && h('div', { class: 'row' },
        button(u.status === 'invited' ? 'Send another invitation' : 'Send a recovery link', () => attempt(() => api('POST', p`users/${id}/invite`)).then(v => v?.link ? reveal('The link', 'Give it to ' + u.username + '. It works once.', v.link) : v && refresh())),
        button('Set a temporary password', () => dialog({ title: 'Temporary password', text: 'All sessions end, and ' + u.username + ' has to choose a new password at the next sign-in.', form: [{ name: 'password', label: 'Password', type: 'password', required: true, autocomplete: 'new-password' }], run: v => api('PUT', p`users/${id}/password`, v) }).then(again)),
        button('Remove passkeys and second factors', () => sure('Remove all passkeys and second factors?', 'Do this only after you have made sure who is asking. All sessions end.', 'Remove them', () => api('DELETE', p`users/${id}/factors`)).then(again), 'danger'))),
    acc && panel('Roles', table([['Role', r => r.role], ['Where', r => scopeText(r.scope)], ['Permissions', r => r.permissions.map(x => tag(x))]], acc.roles, 'No roles.', 'Roles'), h('p', {}, link('Assign a role', 'assignments', 'user', u.id), ' · ', link('Show the graph', 'explorer', 'graph', 'user', u.id))),
    secondary?.length > 0 && panel('Relationships', table([['Relationship', t => code(tuple(t))], ['Until', t => t.expires_at ? when(t.expires_at) : 'always'], ['From', t => t.source || 'by hand']], secondary, '', 'Relationships')),
    del?.items.length > 0 && panel('Delegations', delegations(del.items, d => api('DELETE', p`delegations/${d.id}`), () => can('tenant:access.write'))),
    service && await tokens(p`users/${id}/tokens`),
    !service && panel('Sessions', sessions(ses.items, s => api('DELETE', p`users/${id}/sessions/${s}`)), write && ses.items.length > 0 && button('End all', () => sure('End all sessions?', u.username + ' is signed out everywhere, in applications too.', 'End them', () => api('DELETE', p`users/${id}/sessions`)).then(again), 'danger')),
    acc?.identities.length > 0 && panel('Accounts elsewhere', table([['Provider', x => x.connection], ['Account', x => x.subject], ['Last used', x => when(x.last_login_at)]], acc.identities, '', 'Accounts elsewhere'))];
}

const kinds = [{ value: 'group', label: 'Group' }, { value: 'team', label: 'Team' }, { value: 'department', label: 'Department' }, { value: 'organization', label: 'Organization' }];
const groupForm = g => [{ name: 'name', label: 'Name', value: g?.name, required: true, max: 200 }, { name: 'kind', label: 'Kind', type: 'select', options: kinds, value: g?.kind ?? 'group' }, { name: 'description', label: 'Description', type: 'textarea', rows: 2, value: g?.description, max: 1000 }, { name: 'attributes', label: 'Attributes', type: 'json', rows: 3, value: g?.attributes ?? {}, empty: {} }];

export async function groups([id, search]) {
  if (id && id !== 'search') return group(id);
  return [head('Groups', canAll('tenant:groups.write') && button('New group', () => dialog({ title: 'New group', submit: 'Create', form: groupForm(), run: v => api('POST', 'groups', v) }).then(g => { if (g) location.hash = '#groups/' + g.id; }), 'primary')),
    filter('Search', search, 'groups', 'search'),
    await pages('groups', { search }, [['Name', g => link(g.name, 'groups', g.id)], ['Kind', g => g.kind], ['Description', g => g.description], ['Kept up by', g => g.managed_by || 'hand']], search ? 'No group matches.' : undefined, 'Groups')];
}

async function group(id) {
  const [g, m] = await Promise.all([get(p`groups/${id}`), get(p`groups/${id}/members`)]);
  const write = canAll('tenant:groups.write'), members = write || can('group:members.write', 'group:' + id);
  const add = type => dialog({ title: type === 'user' ? 'Add a person' : 'Add a group', text: type === 'group' && 'All its members become members here too.', submit: 'Add', form: [{ name: 'id', label: type === 'user' ? 'Username or email' : 'Name of the group', type, required: true }, { name: 'expires_at', label: 'Until (optional)', type: 'when' }],
    run: v => api('PUT', p`groups/${id}/members/${type}/${v.id}`, { relation: 'member', expires_at: v.expires_at }) }).then(again);
  return [head([g.name, ' ', tag(g.kind)],
    write && button('Edit', () => dialog({ title: 'Edit ' + g.name, form: groupForm(g), run: v => api('PATCH', p`groups/${id}`, v) }).then(again)),
    write && button('Delete', () => sure('Delete ' + g.name + '?', 'Members lose everything they had through this group.', 'Delete', () => api('DELETE', p`groups/${id}`)).then(ok => { if (ok) location.hash = '#groups'; }), 'danger')),
    g.description && h('p', {}, g.description),
    g.managed_by === 'scim' && h('p', { class: 'notice' }, 'This group is kept up to date by your directory (SCIM).'),
    panel('Members', table([['Name', x => link(x.name || x.id, x.type === 'user' ? 'users' : 'groups', x.id)], ['Kind', x => x.type === 'user' ? 'Person' : 'Group'], ['Until', x => x.expires_at ? when(x.expires_at) : 'always'], ['From', x => x.source || 'by hand'],
      ['', x => members && button('Remove', () => attempt(() => api('DELETE', p`groups/${id}/members/${x.type}/${x.id}` + '?relation=' + encodeURIComponent(x.relation))).then(again), 'danger')]], m.items, 'Nobody.', 'Members'),
      members && h('div', { class: 'row' }, button('Add a person', () => add('user'), 'primary'), button('Add a group', () => add('group')))),
    h('p', {}, can('tenant:access.read') && [link('Assign a role to its members', 'assignments', 'group', id), ' · ', link('Show the graph', 'explorer', 'graph', 'group', id)]), h('p', { class: 'small' }, 'ID ', code(id))];
}
