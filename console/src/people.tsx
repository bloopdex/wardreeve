// Users, service accounts, groups and sessions.
import { api, called, can, canAll, get, go, p, plain, refresh, useData, type Paged } from './lib';
import type { AssignmentRow, Delegation, Factors, Group, Member, Session, SessionRow, User, UserAccess } from './types';
import { Confirmed, Delegations, Device, Events, Methods, Sessions, Source, Tokens } from './account';
import { ID, Named, RoleName, Thing, Values } from './names';
import { Facets, groups, people, useModels, type Common } from './select';
import { Ago, Button, Facts, Head, Link, Pages, Panel, Row, Search, State, Table, Tag, Tags, Technical, Wait, When, act, ask, askThen, attempt, reveal, sure, sureThen, type Field } from './ui';

/** Attributes, with those that the policies of applications know as suggestions. */
function KnownFacets({ name, value }: { name: string; value?: Record<string, unknown> }) {
  const q = useModels();
  return <Facets name={name} value={value} known={Object.assign({}, ...(q.data ?? []).map(x => x.model.principal))} />;
}
const attributes = (value?: Record<string, unknown>): Field => ({ name: 'attributes', label: 'Attributes', type: 'own', parts: true, help: 'Facts that policies can use, such as the department or a clearance level. A change can give or take access.', view: (c: Common) => <KnownFacets name={c.name} value={value} /> });

const userForm = (u: User | null, service: boolean): (Field | false)[] => [
  (!u || called(u) === u.username) && { name: 'username', label: 'Username', value: u?.username, required: true, max: 128 },
  { name: 'name', label: service ? 'What is it for?' : 'Name', value: u?.name, max: 200 },
  !service && { name: 'email', label: 'Email', type: 'email', value: u?.email },
  !service && { name: 'phone', label: 'Phone', value: u?.phone, placeholder: '+4930123456' },
  can('tenant:users.attributes') && attributes(u?.attributes),
];
const clean = (v: Record<string, any>) => { for (const k of ['email', 'phone']) if (v[k] === '') v[k] = null; return v; };

export const Users = ([id, search]: string[]) => id && id !== 'search' ? <Person id={id} /> : <People kind="human" search={search} />;
export const Services = ([, search]: string[]) => <People kind="service" search={search} />;

function People({ kind, search }: { kind: 'human' | 'service'; search?: string }) {
  const service = kind === 'service', title = service ? 'Service accounts' : 'Users', place = service ? 'services' : 'users';
  const add = async () => {
    const u = await ask({
      title: service ? 'New service account' : 'New user', submit: 'Create', form: [...userForm(null, service), !service && { name: 'invite', label: 'Invite them to choose how they sign in', type: 'check', value: true }],
      run: ({ invite, ...v }) => {
        clean(v);
        if (!v.email) delete v.email;
        if (!v.phone) delete v.phone;
        return api('POST', 'users', { ...v, kind, status: invite ? 'invited' : 'active' });
      },
    });
    if (u?.link) await reveal('The invitation', 'Give this link to ' + called(u) + '. It works once, for three days.', u.link);
    if (u) go('users', u.id);
  };
  return <>
    <Head title={title} lead={service ? 'Programs that act for themselves. A client that acts for itself has one of its own.' : 'The people of this organization, whether made here, by your directory, or at their first sign-in.'}>
      {can('tenant:users.write') && <Button tone="primary" onClick={add}>{service ? 'New service account' : 'New user'}</Button>}</Head>
    <Search label={service ? 'Search' : 'Search by username, name or email'} value={search} to={[place, 'search']} />
    <Pages<User> path="users" query={{ search, kind }} name={title} none={search ? 'Nobody matches.' : 'There are none yet.'} cols={[['Username', u => <><Link to={['users', u.id]}>{called(u)}</Link><ID of={u.id} /></>], ['Name', u => u.name], !service && ['Email', u => u.email],
      ['Status', u => <State of={u.status} />], !service && ['Last sign-in', u => <Ago at={u.last_login_at} />]]} />
  </>;
}

function Person({ id }: { id: string }) {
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
    if (v?.link) await reveal('The link', 'Give it to ' + called(u) + '. It works once.', v.link);
    else if (v) refresh();
  };
  const remove = async () => { if (await sure('Delete ' + called(u) + '?', 'The account, its access and its personal data are erased for good.', 'Delete', () => api('DELETE', path))) go(service ? 'services' : 'users'); };
  return <>
    <Head name={called(u)} title={<>{called(u)} <State of={u.status} /></>} up={service ? ['Service accounts', 'services'] : ['Users', 'users']}>{write && <>
      <Button onClick={() => askThen({ title: 'Edit ' + called(u), form: userForm(u, service), run: v => api('PATCH', path, clean(v)), done: 'The changes are saved.' })}>Edit</Button>
      {u.status === 'suspended' ? <Button tone="primary" onClick={() => act(() => api('PATCH', path, { status: 'active' }), 'The account is active.')}>Activate</Button>
        : <Button tone="danger" onClick={() => sureThen('Suspend ' + called(u) + '?', 'All sessions and tokens end at once. The account and its access stay until you activate it again.', 'Suspend', () => api('PATCH', path, { status: 'suspended' }))}>Suspend</Button>}
      <Button tone="danger" onClick={remove}>Delete</Button></>}</Head>
    {u.managed_by === 'scim' && <p className="notice">This account is kept up to date by your directory (SCIM). Changes here may be overwritten.</p>}
    <div className="split">
      <Panel title="Profile"><Facts list={[['Name', u.name], !service && ['Email', u.email && <>{u.email} <Confirmed u={u} /></>], !service && ['Phone', u.phone], ['Created', <When at={u.created_at} />], !service && ['Last sign-in', <When at={u.last_login_at} />],
        ['Kept up by', u.managed_by === 'scim' ? 'your directory' : 'hand'], Object.keys(u.attributes ?? {}).length > 0 && ['Attributes', <Values of={u.attributes} />]]} />
        <Technical of={{ ID: u.id, 'External ID': u.external_id, Attributes: u.attributes }} /></Panel>
      {f && <Panel title="Sign-in">
        <Facts list={[['Passkeys', f.passkeys.length ? <Tags of={f.passkeys.map(k => k.name)} /> : 'none'], ['Password', f.password ? <>set <When at={f.password_changed_at} />{f.must_change && <> <Tag tone="warn">temporary</Tag></>}</> : 'none'],
          ['Authenticator apps', String(f.totps.length)], ['Recovery codes left', String(f.recovery_codes_left)]]} />
        {write && <Row><Button onClick={invite}>{u.status === 'invited' ? 'Send another invitation' : 'Send a recovery link'}</Button>
          <Button onClick={() => askThen({
            title: 'Temporary password', text: 'All sessions end, and ' + called(u) + ' has to choose a new password at the next sign-in.',
            form: [{ name: 'password', label: 'Password', type: 'password', required: true, autocomplete: 'new-password' }], run: v => api('PUT', path + '/password', v),
          })}>Set a temporary password</Button>
          <Button tone="danger" onClick={() => sureThen('Remove all passkeys and second factors?', 'Do this only after you have made sure who is asking. All sessions end.', 'Remove them', () => api('DELETE', path + '/factors'))}>Remove passkeys and second factors</Button></Row>}
      </Panel>}
    </div>
    {access && <Panel title="Roles" note="Also those that come through a group." actions={<><Link to={['explorer', 'person', id]}>Everything they have access to</Link>{can('tenant:access.write') && <Link to={['assignments', 'user', id]}>Assign a role</Link>}</>}>
      <Table name="Roles" rows={access.roles} none="No roles." cols={[['Role', r => <RoleName of={r.role} link />], ['Where', r => <Thing of={r.scope} />], ['Allows', r => r.permissions.includes('*:*') ? <Tag tone="warn">everything</Tag> : r.permissions.length + (r.permissions.length === 1 ? ' permission' : ' permissions')]]} /></Panel>}
    {inGroups.length > 0 && <Panel title="Groups"><Table name="Groups" rows={inGroups} cols={[['Group', t => <Named of={t.object} />], ['As', t => plain(t.relation)], ['Until', t => <When at={t.expires_at} none="always" />], ['From', t => <Source of={t.source} />]]} /></Panel>}
    {direct.length > 0 && <Panel title="Relationships" note="What applications say about this person."><Table name="Relationships" rows={direct} cols={[['Is', t => plain(t.relation)], ['Of', t => <Thing of={t.object} />], ['Until', t => <When at={t.expires_at} none="always" />], ['From', t => <Source of={t.source} />]]} /></Panel>}
    {delegations && delegations.items.length > 0 && <Panel title="Delegations"><Delegations list={delegations.items} end={d => api('DELETE', p`delegations/${d.id}`)} mine={() => can('tenant:access.write')} /></Panel>}
    {service ? <Tokens path={path + '/tokens'} /> : <Panel title="Sessions" actions={write && sessions.items.length > 0 && <Button tone="danger" onClick={() => sureThen('End all sessions?', called(u) + ' is signed out everywhere, in applications too.', 'End them', () => api('DELETE', path + '/sessions'))}>End all</Button>}>
      <Sessions list={sessions.items} end={s => api('DELETE', path + p`/sessions/${s}`)} /></Panel>}
    {access && access.identities.length > 0 && <Panel title="Accounts elsewhere"><Table name="Accounts elsewhere" rows={access.identities} cols={[['Provider', x => x.connection], ['Connected', x => <><When at={x.created_at} /><ID of={x.subject} /></>], ['Last used', x => <When at={x.last_login_at} />]]} /></Panel>}
    {can('tenant:audit.read') && <Panel title="Activity"><Events path="audit" query={{ target: 'user:' + id, limit: 10 }} /></Panel>}
  </>;
}

const kinds = [{ value: 'group', label: 'Group' }, { value: 'team', label: 'Team' }, { value: 'department', label: 'Department' }, { value: 'organization', label: 'Organization' }];
const groupForm = (g?: Group): Field[] => [{ name: 'name', label: 'Name', value: g?.name, required: true, max: 200 }, { name: 'kind', label: 'Kind', type: 'select', options: kinds, value: g?.kind ?? 'group' },
  { name: 'description', label: 'Description', type: 'textarea', rows: 2, value: g?.description, max: 1000 }, { ...attributes(g?.attributes), help: undefined }];

export function Groups([id, search]: string[]) {
  if (id && id !== 'search') return <OneGroup id={id} />;
  const add = async () => { const g = await ask<Group>({ title: 'New group', submit: 'Create', form: groupForm(), run: v => api('POST', 'groups', v) }); if (g) go('groups', g.id); };
  return <>
    <Head title="Groups" lead="Teams, departments and organizations. What a group may do, its members may do, and so may the members of groups inside it.">{canAll('tenant:groups.write') && <Button tone="primary" onClick={add}>New group</Button>}</Head>
    <Search label="Search" value={search} to={['groups', 'search']} />
    <Pages<Group> path="groups" query={{ search }} name="Groups" none={search ? 'No group matches.' : 'There are none yet.'} cols={[['Name', g => <Link to={['groups', g.id]}>{g.name}</Link>], ['Kind', g => g.kind], ['Description', g => g.description], ['Kept up by', g => g.managed_by || 'hand']]} />
  </>;
}

function OneGroup({ id }: { id: string }) {
  const path = p`groups/${id}`, q = useData(() => Promise.all([get<Group>(path), get<Paged<Member>>(path + '/members'), can('tenant:access.read') ? get<Paged<AssignmentRow>>('assignments', { subject_type: 'group', subject_id: id }) : null]), id);
  if (!q.data) return <><Head title="Group" up={['Groups', 'groups']} /><Wait on={q} /></>;
  const [g, m, held] = q.data, write = canAll('tenant:groups.write'), members = write || can('group:members.write', 'group:' + id);
  const add = (type: 'user' | 'group') => askThen({
    title: type === 'user' ? 'Add people' : 'Add groups', text: type === 'group' && 'All its members become members here too.', submit: 'Add',
    form: [{ name: 'ids', label: type === 'user' ? 'People' : 'Groups', type: 'pick', from: type === 'user' ? people() : groups, many: true, required: true, help: 'Type a part of the name. You can choose several.' }, { name: 'expires_at', label: 'Until (optional)', type: 'when' }],
    run: async v => { for (const m of v.ids) await api('PUT', path + p`/members/${type}/${m}`, { relation: 'member', expires_at: v.expires_at }); return true; }, done: 'Added.',
  });
  const remove = async () => { if (await sure('Delete ' + g.name + '?', 'Members lose everything they had through this group.', 'Delete', () => api('DELETE', path))) go('groups'); };
  return <>
    <Head name={g.name} title={<>{g.name} <Tag>{g.kind}</Tag></>} lead={g.description} up={['Groups', 'groups']}>{write && <>
      <Button onClick={() => askThen({ title: 'Edit ' + g.name, form: groupForm(g), run: v => api('PATCH', path, v) })}>Edit</Button><Button tone="danger" onClick={remove}>Delete</Button></>}</Head>
    {g.managed_by === 'scim' && <p className="notice">This group is kept up to date by your directory (SCIM).</p>}
    {Object.keys(g.attributes ?? {}).length > 0 && <Panel title="Attributes"><Values of={g.attributes} /></Panel>}
    <Panel title="Members" actions={members && <><Button tone="primary" onClick={() => add('user')}>Add people</Button><Button onClick={() => add('group')}>Add groups</Button></>}>
      <Table name="Members" rows={m.items} none="Nobody." text={x => x.name} bulk={[members && { name: 'Remove', danger: true, run: l => sureThen('Remove ' + l.length + ' from ' + g.name + '?', 'They lose what they had through this group.', 'Remove', async () => { for (const x of l) await api('DELETE', path + p`/members/${x.type}/${x.id}` + '?relation=' + encodeURIComponent(x.relation)); }) }]} cols={[['Name', x => <Named of={{ type: x.type, id: x.id }} />, x => x.name], ['Kind', x => x.type === 'user' ? 'Person' : 'Group', x => x.type], ['As', x => plain(x.relation), x => x.relation],
        ['Until', x => <When at={x.expires_at} none="always" />, x => x.expires_at ?? '9'], ['From', x => <Source of={x.source} />],
        ['', x => members && <Button tone="danger" onClick={() => act(() => api('DELETE', path + p`/members/${x.type}/${x.id}` + '?relation=' + encodeURIComponent(x.relation)))}>Remove</Button>]]} />
    </Panel>
    {held && <Panel title="What its members get" actions={<>{can('tenant:access.write') && <Link to={['assignments', 'group', id]}>Assign a role</Link>}<Link to={['explorer', 'graph', 'group', id]}>Show it as a map</Link></>}>
      <Table name="Roles of the group" rows={held.items} none="No role is given to this group. It can still have relationships in applications." cols={[['Role', a => <RoleName of={a.role} link />], ['Where', a => <Thing of={a.scope} />], ['Until', a => <When at={a.expires_at} none="always" />]]} /></Panel>}
    <Technical of={{ ID: g.id, 'External ID': g.external_id, Attributes: g.attributes }} />
  </>;
}

/** Everybody's sessions. */
export const AllSessions = () => <>
  <Head title="Sessions" lead="Who is signed in now, in the console and in applications. Ending a session also ends its tokens, and tells the applications that registered for it." />
  <Pages<SessionRow> path="sessions" name="Sessions" none="Nobody is signed in." cols={[['Who', s => <Link to={['users', s.user_id]}>{s.username}</Link>], ['Device', s => <Device of={s} />], ['Address', s => s.ip], ['Signed in', s => <When at={s.auth_time} />], ['Last seen', s => <Ago at={s.last_seen_at} />],
    ['Signed in with', s => <><Methods of={s.amr} />{s.aal > 1 && <Tag tone="good">two factors</Tag>}{s.risk > 0 && <Tag tone="warn">unusual</Tag>}</>],
    ['', s => can('tenant:users.write') && <Button tone="danger" onClick={() => sureThen('End this session?', s.username + ' has to sign in again there.', 'End it', () => api('DELETE', p`users/${s.user_id}/sessions/${s.id}`))}>End</Button>]]} />
</>;
