// Users, service accounts, groups and sessions.
import { useState } from 'react';
import { api, at, called, can, canAll, get, go, newcomers, p, plain, refresh, useData, type Newcomer, type Paged } from './lib';
import type { AssignmentRow, Delegation, Factors, Group, ImportedItem, Member, Session, SessionRow, User, UserAccess, UserImported } from './types';
import { Confirmed, Delegations, Device, Methods, Sessions, Source, Tokens } from './account';
import { Events } from './events';
import { ID, Named, RoleName, Thing, Values } from './names';
import { Facets, groups, people, useModels, Value, type Common } from './select';
import { Ago, Avatar, Button, Empty, Facts, Go, Head, Lead, Link, Menu, Pages, Panel, Search, Segments, State, Table, Tag, Technical, Wait, When, act, ask, askThen, attempt, many, reveal, sure, sureThen, toast, type Action, type Field } from './ui';

/** Attributes, with those that the policies of applications know as suggestions. */
function KnownFacets({ name, value }: { name: string; value?: Record<string, unknown> }) {
  const q = useModels();
  return <Facets name={name} value={value} known={Object.assign({}, ...(q.data ?? []).map(x => x.model.principal))} />;
}
const attributes = (value?: Record<string, unknown>): Field => ({ name: 'attributes', label: 'Attributes', type: 'own', parts: true, help: 'Facts that policies can use, such as the department or a clearance level. A change can give or take access.', view: (c: Common) => <KnownFacets name={c.name} value={value} /> });

const userForm = (u: User | null, service: boolean): (Field | false)[] => [
  (!u || called(u) === u.username) && { name: 'username', label: 'Username', value: u?.username, required: true, max: 128, help: service ? 'Such as nightly-export.' : undefined },
  { name: 'name', label: service ? 'Purpose' : 'Name', value: u?.name, max: 200, help: service ? 'What the account is for.' : undefined },
  !service && { name: 'email', label: 'Email', type: 'email', value: u?.email },
  !service && { name: 'phone', label: 'Phone', value: u?.phone, placeholder: '+4930123456' },
  can('tenant:users.attributes') && attributes(u?.attributes),
];
const clean = (v: Record<string, any>) => { for (const k of ['email', 'phone']) if (v[k] === '') v[k] = null; return v; };

const shown = (u: User) => u.name || called(u), kindOf = (u: User) => u.kind === 'service' ? 'service' as const : 'user' as const;
async function make(service: boolean) {
  const u = await ask({
    title: service ? 'Create a service account' : 'Add a user', submit: service ? 'Create' : 'Add user', form: [...userForm(null, service), !service && { name: 'invite', label: 'Send an invitation', type: 'check', value: true, help: 'They choose themselves how they sign in. Otherwise you set a temporary password.' }],
    run: ({ invite, ...v }) => {
      clean(v);
      if (!v.email) delete v.email;
      if (!v.phone) delete v.phone;
      return api('POST', 'users', { ...v, kind: service ? 'service' : 'human', status: invite ? 'invited' : 'active' });
    }, done: service ? 'The service account was created.' : 'The user was added.',
  });
  if (u?.link) await reveal('Invitation link', 'Give this link to ' + called(u) + '. It works once, for three days.', u.link);
  if (u) go('users', u.id);
}
export const newUser = () => make(false);
export const newService = () => make(true);

/** Brings accounts from another system. All of them are tried before the first is made. */
async function bring() {
  const list = await ask<Newcomer[]>({
    title: 'Import users', submit: 'Check', wide: true,
    text: 'From another system or a spreadsheet: CSV with the names of the columns in the first line, or JSON. username is required; name, email, email_verified, phone, status, attributes.department and others can follow. With password_hash people keep their passwords.',
    form: [{ name: 'list', label: 'Users', type: 'own', parts: true, view: (c: Common) => <Listed name={c.name} /> }],
    run: ({ list }) => newcomers(list ?? ''),
  });
  if (!list) return;
  const send = async (dry_run: boolean) => {
    const out: ImportedItem[] = [];
    for (let i = 0; i < list.length; i += 100) out.push(...(await api<UserImported>('POST', 'users/import', { users: list.slice(i, i + 100), dry_run })).items);
    return out;
  };
  const refused = (l: ImportedItem[]) => <Table name="Refused" rows={l.filter(x => x.error)} none={null} cols={[['User', x => <span className="name">{x.username || 'No name'}</span>], ['Why not', x => x.error]]} />;
  const tried = await attempt(() => send(true));
  if (!tried || tried === true) return;
  const good = tried.filter(x => !x.error).length, bad = tried.length - good;
  if (!good) { await ask({ title: 'Nobody can be imported', submit: 'Close', wide: true, body: refused(tried) }); return; }
  const done = await ask<ImportedItem[]>({
    title: 'Import ' + many(good, 'user') + '?', submit: 'Import', wide: true, text: bad ? many(bad, 'user') + ' will be left out. You can correct and import them later.' : 'Nothing speaks against it. Nobody is told by email.', body: bad > 0 && refused(tried), run: () => send(false),
  });
  if (!done) return;
  const made = done.filter(x => !x.error).length;
  if (made < good) await ask({ title: many(made, 'user') + ' imported', submit: 'Close', wide: true, body: refused(done) }); else toast(many(made, 'user') + ' imported.');
  refresh();
}
function Listed({ name }: { name: string }) {
  const [text, set] = useState('');
  return <><Value name={name} value={text} problem={text.trim() ? undefined : 'Choose a file, or paste its content.'} />
    <input type="file" aria-label="File with users" accept=".csv,.json,.jsonl,.ndjson,.txt" onChange={async ev => { const f = ev.target.files?.[0]; if (f) set(await f.text()); }} />
    <textarea className="code-text" rows={10} aria-label="Content" placeholder={'username,name,email,email_verified\nada,Ada Lovelace,ada@example.com,true'} value={text} onChange={ev => set(ev.target.value)} /></>;
}

/** What one can do with an account, in its row and on its page. */
function doings(u: User): Action[] {
  const path = p`users/${u.id}`, name = called(u), service = u.kind === 'service';
  if (!can('tenant:users.write')) return [];
  return [
    { name: 'Edit', icon: 'edit', run: async () => {
      const now = await attempt(() => get<User>(path)); // as it is now, and not as the list had it
      if (now && now !== true) await askThen({ title: 'Edit ' + name, form: userForm(now, service), run: v => api('PATCH', path, clean(v), undefined, now), done: 'The changes were saved.' });
    } },
    u.status === 'suspended' ? { name: 'Activate', icon: 'power', run: () => act(() => api('PATCH', path, { status: 'active' }), 'The account is active.') }
      : { name: 'Suspend', icon: 'power', run: () => sureThen('Suspend ' + name + '?', 'All sessions and tokens end at once. The account and its access stay until you activate it again.', 'Suspend', () => api('PATCH', path, { status: 'suspended' }), name + ' is suspended.') },
    { name: u.valid_until ? 'Change the end date' : 'Set an end date', icon: 'clock', run: () => askThen({ title: 'End of ' + name, text: 'The account is suspended then, by itself, and all its sessions end. For contractors, guests and trials.', form: [{ name: 'valid_until', label: 'Ends on', type: 'when', value: u.valid_until, help: 'Empty: the account has no end.' }], run: v => api('PATCH', path, { valid_until: v.valid_until ?? null }), done: 'The changes were saved.' }) },
    { name: 'Delete', icon: 'trash', danger: true, run: async () => { if (await sure('Delete ' + name + '?', 'The account, its access and its personal data are erased for good.', 'Delete', () => api('DELETE', path), name + ' was deleted.')) { go(service ? 'services' : 'users'); refresh(); } } },
  ];
}

export const Users = ([id, ...rest]: string[]) => id && id !== 'search' ? <Person id={id} tab={rest[0]} /> : <People kind="human" search={rest[0]} state={rest[1]} />;
export const Services = ([, search, state]: string[]) => <People kind="service" search={search} state={state} />;

function People({ kind, search: begun = '', state: first = '' }: { kind: 'human' | 'service'; search?: string; state?: string }) {
  const service = kind === 'service', title = service ? 'Service accounts' : 'Users', place = service ? 'services' : 'users', write = can('tenant:users.write'), [search, look] = useState(begun), [status, only] = useState(first);
  const to = (q: string, s: string) => at(place, ...(q || s ? ['search', q, ...(s ? [s] : [])] : []));
  const add = write && <Button tone="primary" icon="plus" onClick={service ? newService : newUser}>{service ? 'New service account' : 'Add user'}</Button>, several = write && !service && canAll('tenant:users.write') && <Button onClick={bring}>Import</Button>;
  return <>
    <Head title={title} lead={service ? 'Accounts for programs that act for themselves. An application client that acts for itself has one of its own.' : 'Everyone in this organization, whether added here, by your directory, or at their first sign-in.'}>{several}{add}</Head>
    <div className="toolbar"><Search label={service ? 'Search by name' : 'Search by name, username or email'} value={search} to={q => to(q, status)} change={look} />
      <Segments label="Status" now={status} set={s => { only(s); history.replaceState(null, '', to(search, s)); }} list={[['', 'All'], ['active', 'Active'], ...(service ? [] : [['invited', 'Invited'] as [string, string]]), ['suspended', 'Suspended']]} /></div>
    <Pages<User> path="users" query={{ search, kind, status }} name={title} called={shown} menu={u => [{ name: 'Open', icon: 'arrow', to: at('users', u.id) }, ...doings(u)]}
      none={search || status ? <Empty icon="search" title="No matches" action={<Button onClick={() => { look(''); only(''); history.replaceState(null, '', at(place)); refresh(); }}>Clear filters</Button>}>{search ? <>Nothing matches “{search}”{status && ' with this status'}.</> : 'Nobody has this status.'}</Empty>
        : <Empty icon={service ? 'services' : 'users'} title={service ? 'No service accounts yet' : 'No users yet'} action={add}>{service ? 'Create one for a script or a server that calls the API with a token of its own.' : 'Add the first person, or connect an identity provider so that people are created at their first sign-in.'}</Empty>}
      cols={[[service ? 'Account' : 'User', u => <Lead mark={<Avatar name={shown(u)} kind={kindOf(u)} />} note={service ? u.name && called(u) : u.email || (u.name && called(u))}><Link to={['users', u.id]}>{service ? called(u) : shown(u)}</Link><ID of={u.id} /></Lead>],
        ['Status', u => <State of={u.status} />], !service && ['Source', u => u.managed_by === 'scim' ? 'Directory' : 'Wardreeve'], service ? ['Created', u => <When at={u.created_at} />] : ['Last sign-in', u => <Ago at={u.last_login_at} />]]} />
  </>;
}

function Person({ id, tab = '' }: { id: string; tab?: string }) {
  const path = p`users/${id}`;
  const q = useData(async () => {
    const u = await get<User>(path), see = can('tenant:access.read');
    return [u, ...await Promise.all([u.kind === 'service' ? null : get<Factors>(path + '/factors'), get<Paged<Session>>(path + '/sessions'), see ? get<UserAccess>(path + '/access') : null, see ? get<Paged<Delegation>>(path + '/delegations') : null])] as const;
  }, id);
  if (!q.data) return <><Head title="User" up={['Users', 'users']} /><Wait on={q} /></>;
  const [u, f, sessions, access, delegations] = q.data, write = can('tenant:users.write'), service = u.kind === 'service';
  const others = access?.relations.filter(t => !t.relation.startsWith('role.')) ?? [], inGroups = others.filter(t => t.object.type === 'group'), direct = others.filter(t => t.object.type !== 'group');
  const invite = async () => {
    const v = await attempt(() => api('POST', path + '/invite'));
    if (v?.link) await reveal(u.status === 'invited' ? 'Invitation link' : 'Recovery link', 'Give it to ' + called(u) + '. It works once.', v.link);
    else if (v) refresh();
  };
  const [edit, ...more] = doings(u), assign = can('tenant:access.write') && <Go to={['assignments', 'user', id]} icon="plus">Assign role</Go>;
  const signin = f && <Panel title="Sign-in methods" actions={write && <Menu label="Manage sign-in" button="Manage" items={[
    { name: u.status === 'invited' ? 'Send another invitation' : 'Send a recovery link', icon: 'send', run: invite },
    { name: 'Set a temporary password', icon: 'keys', run: () => askThen({
      title: 'Set a temporary password', text: 'All sessions end, and ' + called(u) + ' has to choose a new password at the next sign-in.',
      form: [{ name: 'password', label: 'Password', type: 'password', required: true, autocomplete: 'new-password' }], run: v => api('PUT', path + '/password', v), done: 'The temporary password is set.',
    }) },
    { name: 'Remove passkeys and second factors', icon: 'trash', danger: true, run: () => sureThen('Remove all passkeys and second factors?', 'Do this only after you have made sure who is asking. All sessions end.', 'Remove them', () => api('DELETE', path + '/factors'), 'They were removed.') }]} />}>
    <Facts list={[['Passkeys', f.passkeys.length ? f.passkeys.map(k => k.name).join(', ') : <span className="none">None</span>], ['Password', f.password ? <>Set <When at={f.password_changed_at} />{f.must_change && <> <Tag tone="warn">Temporary</Tag></>}</> : <span className="none">None</span>],
      ['Authenticator apps', f.totps.length || <span className="none">None</span>], ['Recovery codes', f.recovery_codes_left ? many(f.recovery_codes_left, 'code') + ' left' : <span className="none">None</span>], ...(access?.identities.map((x): [string, React.ReactNode] => [x.connection, <>Connected <When at={x.created_at} /><ID of={x.subject} /></>]) ?? [])]} /></Panel>;
  const parts: Record<string, () => React.ReactNode> = {
    '': () => <div className="split">
      <Panel title="Profile"><Facts list={[service ? ['Purpose', u.name] : ['Name', u.name], ['Username', called(u)], !service && ['Email', u.email && <>{u.email} <Confirmed u={u} /></>], !service && ['Phone', u.phone], ['Created', <When at={u.created_at} />], !service && ['Last sign-in', <When at={u.last_login_at} />], u.valid_until && ['Ends', <When at={u.valid_until} />],
        ['Source', u.managed_by === 'scim' ? 'Your directory (SCIM)' : 'Wardreeve'], ...(Object.keys(u.attributes ?? {}).length > 0 ? [['Attributes', <Values of={u.attributes} />] as [string, React.ReactNode]] : [])]} />
        <Technical of={{ ID: u.id, 'External ID': u.external_id, Attributes: u.attributes }} /></Panel>
      <div>{signin}{access && <Panel title="Access" actions={<Go tone="quiet" to={['users', id, 'access']}>View all</Go>}><Facts list={[['Roles', access.roles.length ? <>{access.roles.slice(0, 5).map((r, i) => <span key={i}>{i > 0 && ', '}<RoleName of={r.role} link /></span>)}{access.roles.length > 5 && ' and ' + (access.roles.length - 5) + ' more'}</> : <span className="none">No roles</span>], ['Groups', inGroups.length ? <>{inGroups.slice(0, 5).map((t, i) => <span key={i}>{i > 0 && ', '}<Named of={t.object} /></span>)}{inGroups.length > 5 && ' and ' + (inGroups.length - 5) + ' more'}</> : <span className="none">No groups</span>]]} /></Panel>}</div>
    </div>,
    access: () => access && <>
      <Panel title="Roles" note="Held directly or through a group." actions={<><Go to={['explorer', 'person', id]} icon="explorer">Everything they can access</Go>{assign}</>}>
        <Table name="Roles" rows={access.roles} none={<Empty icon="roles" title="No roles" action={assign}>{called(u)} holds no role, directly or through a group.</Empty>} cols={[['Role', r => <span className="name"><RoleName of={r.role} link /></span>], ['Applies to', r => <Thing of={r.scope} />], ['Allows', r => r.permissions.includes('*:*') ? <Tag tone="warn">Everything</Tag> : many(r.permissions.length, 'permission')]]} /></Panel>
      <Panel title="Groups"><Table name="Groups" rows={inGroups} none="Not a member of any group." cols={[['Group', t => <span className="name"><Named of={t.object} /></span>], ['Membership', t => plain(t.relation)], ['Expires', t => <When at={t.expires_at} />], ['Source', t => <Source of={t.source} />]]} /></Panel>
      {direct.length > 0 && <Panel title="Relationships" note="What applications say about this account."><Table name="Relationships" rows={direct} cols={[['Object', t => <span className="name"><Thing of={t.object} /></span>], ['Relation', t => plain(t.relation)], ['Expires', t => <When at={t.expires_at} />], ['Source', t => <Source of={t.source} />]]} /></Panel>}
      {delegations && delegations.items.length > 0 && <Panel title="Delegations"><Delegations list={delegations.items} end={d => api('DELETE', p`delegations/${d.id}`)} mine={() => can('tenant:access.write')} /></Panel>}</>,
    tokens: () => <Tokens path={path + '/tokens'} />,
    sessions: () => <Panel title="Active sessions" actions={write && sessions.items.length > 0 && <Button tone="danger" onClick={() => sureThen('End all sessions?', called(u) + ' is signed out everywhere, in applications too.', 'End all', () => api('DELETE', path + '/sessions'), 'All sessions have ended.')}>End all</Button>}>
      <Sessions list={sessions.items} end={s => api('DELETE', path + p`/sessions/${s}`)} /></Panel>,
    activity: () => <Events path="audit" query={{ target: 'user:' + id, limit: 25 }} />,
  };
  const now = parts[tab] ? tab : '';
  return <>
    <Head name={called(u)} mark={<Avatar name={shown(u)} kind={kindOf(u)} big />} title={service ? called(u) : shown(u)} state={<State of={u.status} />} lead={service ? u.name : u.name ? [called(u), u.email !== called(u) && u.email].filter(Boolean).join(' · ') : u.email} up={service ? ['Service accounts', 'services'] : ['Users', 'users']}
      tabs={{ now: now || id, list: [['Overview', 'users', id], access && ['Access', 'users', id, 'access'], service ? ['API tokens', 'users', id, 'tokens'] : ['Sessions', 'users', id, 'sessions'], can('tenant:audit.read') && ['Activity', 'users', id, 'activity']] }}>
      {edit && <Button onClick={edit.run!}>{edit.name}</Button>}<Menu label={'More actions for ' + called(u)} items={more} /></Head>
    {u.managed_by === 'scim' && <p className="notice">Your directory (SCIM) keeps this account up to date. Changes made here may be overwritten.</p>}
    {parts[now]!()}
  </>;
}

// ------------------------------------------------------------------ groups

const kinds = [{ value: 'group', label: 'Group' }, { value: 'team', label: 'Team' }, { value: 'department', label: 'Department' }, { value: 'organization', label: 'Organization' }];
const groupForm = (g?: Group): Field[] => [{ name: 'name', label: 'Name', value: g?.name, required: true, max: 200 }, { name: 'kind', label: 'Kind', type: 'select', options: kinds, value: g?.kind ?? 'group' },
  { name: 'description', label: 'Description', type: 'textarea', rows: 2, value: g?.description, max: 1000 }, { ...attributes(g?.attributes), help: undefined }];
export async function newGroup() {
  const g = await ask<Group>({ title: 'Create a group', submit: 'Create group', form: groupForm(), run: v => api('POST', 'groups', v), done: 'The group was created. Now add its members.' });
  if (g) go('groups', g.id);
}
const groupDoings = (g: Group): Action[] => canAll('tenant:groups.write') ? [{ name: 'Edit', icon: 'edit', run: async () => {
  const now = await attempt(() => get<Group>(p`groups/${g.id}`));
  if (now && now !== true) await askThen({ title: 'Edit ' + g.name, form: groupForm(now), run: v => api('PATCH', p`groups/${g.id}`, v, undefined, now), done: 'The changes were saved.' });
} },
  { name: 'Delete', icon: 'trash', danger: true, run: async () => { if (await sure('Delete ' + g.name + '?', 'Members lose everything they had through this group.', 'Delete', () => api('DELETE', p`groups/${g.id}`), g.name + ' was deleted.')) { go('groups'); refresh(); } } }] : [];

export function Groups([id, search]: string[]) { return id && id !== 'search' ? <OneGroup id={id} /> : <GroupList begun={search} />; }
function GroupList({ begun = '' }: { begun?: string }) {
  const [search, look] = useState(begun), add = canAll('tenant:groups.write') && <Button tone="primary" icon="plus" onClick={newGroup}>New group</Button>;
  return <>
    <Head title="Groups" lead="Teams, departments and other sets of people. Members can do whatever their group can, and so can members of groups inside it.">{add}</Head>
    <div className="toolbar"><Search label="Search groups" value={search} to={q => at('groups', ...(q ? ['search', q] : []))} change={look} /></div>
    <Pages<Group> path="groups" query={{ search }} name="Groups" called={g => g.name} menu={g => [{ name: 'Open', icon: 'arrow', to: at('groups', g.id) }, ...groupDoings(g)]}
      none={search ? <Empty icon="search" title="No matches">No group matches “{search}”.</Empty> : <Empty icon="groups" title="No groups yet" action={add}>Give roles to a group instead of to each person: whoever joins has them, whoever leaves loses them.</Empty>}
      cols={[['Group', g => <Lead mark={<Avatar name={g.name} kind="group" />} note={g.description}><Link to={['groups', g.id]}>{g.name}</Link></Lead>], ['Kind', g => plain(g.kind)], ['Source', g => g.managed_by === 'scim' ? 'Directory' : plain(g.managed_by || 'wardreeve')], ['Changed', g => <Ago at={g.updated_at} />]]} />
  </>;
}

function OneGroup({ id }: { id: string }) {
  const path = p`groups/${id}`, q = useData(() => Promise.all([get<Group>(path), can('tenant:access.read') ? get<Paged<AssignmentRow>>('assignments', { subject_type: 'group', subject_id: id, limit: 500 }) : null]), id);
  if (!q.data) return <><Head title="Group" up={['Groups', 'groups']} /><Wait on={q} /></>;
  const [g, held] = q.data, write = canAll('tenant:groups.write'), members = write || can('group:members.write', 'group:' + id), off = (x: Member) => api('DELETE', path + p`/members/${x.type}/${x.id}` + '?relation=' + encodeURIComponent(x.relation));
  const add = (type: 'user' | 'group') => askThen({
    title: type === 'user' ? 'Add members' : 'Add groups as members', text: type === 'group' && 'All their members become members here too.', submit: 'Add',
    form: [{ name: 'ids', label: type === 'user' ? 'People' : 'Groups', type: 'pick', from: type === 'user' ? people() : groups, many: true, required: true, help: 'Type a part of the name. You can choose several.' }, { name: 'expires_at', label: 'Ends on (optional)', type: 'when' }],
    run: async v => { for (const m of v.ids) await api('PUT', path + p`/members/${type}/${m}`, { relation: 'member', expires_at: v.expires_at }); return true; }, done: 'The members were added.',
  });
  const adding = members && <Button tone="primary" icon="plus" onClick={() => add('user')}>Add members</Button>, [edit, ...more] = groupDoings(g);
  return <>
    <Head name={g.name} mark={<Avatar name={g.name} kind="group" big />} title={g.name} state={<Tag>{plain(g.kind)}</Tag>} lead={g.description} up={['Groups', 'groups']}>
      {edit && <Button onClick={edit.run!}>Edit</Button>}<Menu label="More actions for the group" items={[{ name: 'Show as a graph', icon: 'explorer', to: at('explorer', 'graph', 'group', id) }, ...more]} /></Head>
    {g.managed_by === 'scim' && <p className="notice">Your directory (SCIM) keeps this group up to date.</p>}
    <Panel title="Members" actions={members && <><Button onClick={() => add('group')}>Add groups</Button>{adding}</>}>
      <Pages<Member> path={path + '/members'} query={{ limit: 100 }} name="Members" none={<Empty icon="users" title="No members yet" action={adding}>Members get everything that is given to the group.</Empty>} text={x => x.name} bulk={[members && { name: 'Remove', danger: true, run: l => sureThen('Remove ' + l.length + ' from ' + g.name + '?', 'They lose what they had through this group.', 'Remove', async () => { for (const x of l) await off(x); }) }]}
        menu={x => [members && { name: 'Remove from the group', icon: 'trash', danger: true, run: () => act(() => off(x), x.name + ' was removed.') }]} cols={[['Member', x => <Lead mark={<Avatar name={x.name} kind={x.type === 'group' ? 'group' : 'user'} />}><Named of={{ type: x.type, id: x.id }} /></Lead>, x => x.name], ['Kind', x => x.type === 'user' ? 'Person' : 'Group', x => x.type], ['Membership', x => plain(x.relation), x => x.relation],
          ['Expires', x => <When at={x.expires_at} />, x => x.expires_at ?? '9'], ['Source', x => <Source of={x.source} />]]} />
    </Panel>
    {held && <Panel title="Roles of this group" note="Every member has them." actions={can('tenant:access.write') && <Go to={['assignments', 'group', id]} icon="plus">Assign role</Go>}>
      <Table name="Roles of the group" rows={held.items} none="This group has no role. It can still have relationships in applications." cols={[['Role', a => <span className="name"><RoleName of={a.role} link /></span>], ['Applies to', a => <Thing of={a.scope} />], ['Expires', a => <When at={a.expires_at} />]]} /></Panel>}
    {Object.keys(g.attributes ?? {}).length > 0 && <Panel title="Attributes"><Values of={g.attributes} /></Panel>}
    <Technical of={{ ID: g.id, 'External ID': g.external_id, Attributes: g.attributes }} />
  </>;
}

/** Everybody's sessions. */
export const AllSessions = () => <>
  <Head title="Sessions" lead="Who is signed in now, here and in applications. Ending a session also ends its tokens and signs people out of applications that asked to be told.">
    {can('tenant:settings.write') && <Button tone="danger" onClick={() => askThen({ title: 'Sign out everybody?', text: 'For when something was stolen and nobody knows how much. Everybody except you has to sign in again, in applications too.', danger: true,
      form: [{ name: 'api_tokens', label: 'End all API tokens too', type: 'check', help: 'Programs and service accounts that use one stop working until they get a new one.' }], submit: 'Sign out everybody', run: v => api('DELETE', 'sessions' + (v.api_tokens ? '?api_tokens=true' : '')), done: 'Everybody else is signed out.' })}>Sign out everybody</Button>}
  </Head>
  <Pages<SessionRow> path="sessions" name="Sessions" none={<Empty icon="sessions" title="Nobody is signed in" />} cols={[['User', s => <Lead mark={<Avatar name={s.username} />} note={s.ip}><Link to={['users', s.user_id]}>{s.username}</Link></Lead>], ['Device', s => <Device of={s} />],
    ['Signed in with', s => <><Methods of={s.amr} />{s.aal > 1 && <> <Tag>Two factors</Tag></>}{s.risk > 0 && <> <Tag tone="warn">Unusual</Tag></>}</>], ['Signed in', s => <When at={s.auth_time} />], ['Last active', s => <Ago at={s.last_seen_at} />],
    ['', s => can('tenant:users.write') && <Button onClick={() => sureThen('End this session?', s.username + ' has to sign in again there.', 'End session', () => api('DELETE', p`users/${s.user_id}/sessions/${s.id}`), 'The session has ended.')}>End</Button>]]} />
</>;
