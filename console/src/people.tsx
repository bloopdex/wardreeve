// Users, service accounts, groups and sessions.
import { api, can, canAll, get, go, p, refresh, scopeText, tuple, useData, type Paged } from './lib';
import type { Delegation, Factors, Group, Member, Session, SessionRow, User, UserAccess } from './types';
import { Confirmed, Delegations, Device, Events, Sessions, Tokens } from './account';
import { Ago, Button, Facts, Head, Json, Link, Pages, Panel, Row, Search, State, Table, Tag, Tags, Wait, When, act, ask, askThen, attempt, reveal, sure, sureThen, type Field } from './ui';

const userForm = (u: User | null, service: boolean): (Field | false)[] => [
  { name: 'username', label: 'Username', value: u?.username, required: true, max: 128 },
  { name: 'name', label: service ? 'What is it for?' : 'Name', value: u?.name, max: 200 },
  !service && { name: 'email', label: 'Email', type: 'email', value: u?.email },
  !service && { name: 'phone', label: 'Phone', value: u?.phone, placeholder: '+4930123456' },
  can('tenant:users.attributes') && { name: 'attributes', label: 'Attributes', type: 'json', rows: 4, value: u?.attributes ?? {}, empty: {}, help: 'Facts that policies can use, such as {"department": "sales", "clearance": 2}. A change can give or take access.' },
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
    if (u?.link) await reveal('The invitation', 'Give this link to ' + u.username + '. It works once, for three days.', u.link);
    if (u) go('users', u.id);
  };
  return <>
    <Head title={title} lead={service ? 'Programs that act for themselves. Clients with the client_credentials grant have one of their own.' : 'The people of this organization, whether made here, by your directory, or at their first sign-in.'}>
      {can('tenant:users.write') && <Button tone="primary" onClick={add}>{service ? 'New service account' : 'New user'}</Button>}</Head>
    <Search label={service ? 'Search' : 'Search by username, name or email'} value={search} to={[place, 'search']} />
    <Pages<User> path="users" query={{ search, kind }} name={title} none={search ? 'Nobody matches.' : 'There are none yet.'} cols={[['Username', u => <Link to={['users', u.id]}>{u.username}</Link>], ['Name', u => u.name], !service && ['Email', u => u.email],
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
  const others = access?.relations.filter(t => !t.relation.startsWith('role.')) ?? [];
  const invite = async () => {
    const v = await attempt(() => api('POST', path + '/invite'));
    if (v?.link) await reveal('The link', 'Give it to ' + u.username + '. It works once.', v.link);
    else if (v) refresh();
  };
  const remove = async () => { if (await sure('Delete ' + u.username + '?', 'The account, its access and its personal data are erased for good.', 'Delete', () => api('DELETE', path))) go(service ? 'services' : 'users'); };
  return <>
    <Head name={u.username} title={<>{u.username} <State of={u.status} /></>} up={service ? ['Service accounts', 'services'] : ['Users', 'users']}>{write && <>
      <Button onClick={() => askThen({ title: 'Edit ' + u.username, form: userForm(u, service), run: v => api('PATCH', path, clean(v)) })}>Edit</Button>
      {u.status === 'suspended' ? <Button tone="primary" onClick={() => act(() => api('PATCH', path, { status: 'active' }), 'The account is active.')}>Activate</Button>
        : <Button tone="danger" onClick={() => sureThen('Suspend ' + u.username + '?', 'All sessions and tokens end at once. The account and its access stay until you activate it again.', 'Suspend', () => api('PATCH', path, { status: 'suspended' }))}>Suspend</Button>}
      <Button tone="danger" onClick={remove}>Delete</Button></>}</Head>
    {u.managed_by === 'scim' && <p className="notice">This account is kept up to date by your directory (SCIM). Changes here may be overwritten.</p>}
    <div className="split">
      <Panel title="Profile"><Facts list={[['Name', u.name], !service && ['Email', u.email && <>{u.email} <Confirmed u={u} /></>], !service && ['Phone', u.phone], ['Created', <When at={u.created_at} />], !service && ['Last sign-in', <When at={u.last_login_at} />],
        u.external_id && ['External ID', u.external_id], ['ID', <code>{u.id}</code>], ['Attributes', Object.keys(u.attributes ?? {}).length > 0 && <Json of={u.attributes} />]]} /></Panel>
      {f && <Panel title="Sign-in">
        <Facts list={[['Passkeys', f.passkeys.length ? <Tags of={f.passkeys.map(k => k.name)} /> : 'none'], ['Password', f.password ? <>set <When at={f.password_changed_at} />{f.must_change && <> <Tag tone="warn">temporary</Tag></>}</> : 'none'],
          ['Authenticator apps', String(f.totps.length)], ['Recovery codes left', String(f.recovery_codes_left)]]} />
        {write && <Row><Button onClick={invite}>{u.status === 'invited' ? 'Send another invitation' : 'Send a recovery link'}</Button>
          <Button onClick={() => askThen({
            title: 'Temporary password', text: 'All sessions end, and ' + u.username + ' has to choose a new password at the next sign-in.',
            form: [{ name: 'password', label: 'Password', type: 'password', required: true, autocomplete: 'new-password' }], run: v => api('PUT', path + '/password', v),
          })}>Set a temporary password</Button>
          <Button tone="danger" onClick={() => sureThen('Remove all passkeys and second factors?', 'Do this only after you have made sure who is asking. All sessions end.', 'Remove them', () => api('DELETE', path + '/factors'))}>Remove passkeys and second factors</Button></Row>}
      </Panel>}
    </div>
    {access && <Panel title="Roles" actions={<><Link to={['assignments', 'user', id]}>Assign a role</Link><Link to={['explorer', 'graph', 'user', id]}>Show the graph</Link></>}>
      <Table name="Roles" rows={access.roles} none="No roles." cols={[['Role', r => r.role], ['Where', r => scopeText(r.scope)], ['Permissions', r => <Tags of={r.permissions} />]]} /></Panel>}
    {others.length > 0 && <Panel title="Relationships"><Table name="Relationships" rows={others} text={tuple} cols={[['Relationship', t => <code>{tuple(t)}</code>], ['Until', t => <When at={t.expires_at} none="always" />], ['From', t => t.source || 'by hand']]} /></Panel>}
    {delegations && delegations.items.length > 0 && <Panel title="Delegations"><Delegations list={delegations.items} end={d => api('DELETE', p`delegations/${d.id}`)} mine={() => can('tenant:access.write')} /></Panel>}
    {service ? <Tokens path={path + '/tokens'} /> : <Panel title="Sessions" actions={write && sessions.items.length > 0 && <Button tone="danger" onClick={() => sureThen('End all sessions?', u.username + ' is signed out everywhere, in applications too.', 'End them', () => api('DELETE', path + '/sessions'))}>End all</Button>}>
      <Sessions list={sessions.items} end={s => api('DELETE', path + p`/sessions/${s}`)} /></Panel>}
    {access && access.identities.length > 0 && <Panel title="Accounts elsewhere"><Table name="Accounts elsewhere" rows={access.identities} cols={[['Provider', x => x.connection], ['Account', x => x.subject], ['Last used', x => <When at={x.last_login_at} />]]} /></Panel>}
    {can('tenant:audit.read') && <Panel title="Activity"><Events path="audit" query={{ target: 'user:' + id, limit: 10 }} /></Panel>}
  </>;
}

const kinds = [{ value: 'group', label: 'Group' }, { value: 'team', label: 'Team' }, { value: 'department', label: 'Department' }, { value: 'organization', label: 'Organization' }];
const groupForm = (g?: Group): Field[] => [{ name: 'name', label: 'Name', value: g?.name, required: true, max: 200 }, { name: 'kind', label: 'Kind', type: 'select', options: kinds, value: g?.kind ?? 'group' },
  { name: 'description', label: 'Description', type: 'textarea', rows: 2, value: g?.description, max: 1000 }, { name: 'attributes', label: 'Attributes', type: 'json', rows: 3, value: g?.attributes ?? {}, empty: {} }];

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
  const path = p`groups/${id}`, q = useData(() => Promise.all([get<Group>(path), get<Paged<Member>>(path + '/members')]), id);
  if (!q.data) return <><Head title="Group" up={['Groups', 'groups']} /><Wait on={q} /></>;
  const [g, m] = q.data, write = canAll('tenant:groups.write'), members = write || can('group:members.write', 'group:' + id);
  const add = (type: 'user' | 'group') => askThen({
    title: type === 'user' ? 'Add a person' : 'Add a group', text: type === 'group' && 'All its members become members here too.', submit: 'Add',
    form: [{ name: 'id', label: type === 'user' ? 'Username or email' : 'Name of the group', type, required: true }, { name: 'expires_at', label: 'Until (optional)', type: 'when' }],
    run: v => api('PUT', path + p`/members/${type}/${v.id}`, { relation: 'member', expires_at: v.expires_at }),
  });
  const remove = async () => { if (await sure('Delete ' + g.name + '?', 'Members lose everything they had through this group.', 'Delete', () => api('DELETE', path))) go('groups'); };
  return <>
    <Head name={g.name} title={<>{g.name} <Tag>{g.kind}</Tag></>} lead={g.description} up={['Groups', 'groups']}>{write && <>
      <Button onClick={() => askThen({ title: 'Edit ' + g.name, form: groupForm(g), run: v => api('PATCH', path, v) })}>Edit</Button><Button tone="danger" onClick={remove}>Delete</Button></>}</Head>
    {g.managed_by === 'scim' && <p className="notice">This group is kept up to date by your directory (SCIM).</p>}
    <Panel title="Members" actions={members && <><Button tone="primary" onClick={() => add('user')}>Add a person</Button><Button onClick={() => add('group')}>Add a group</Button></>}>
      <Table name="Members" rows={m.items} none="Nobody." text={x => x.name} cols={[['Name', x => <Link to={[x.type === 'user' ? 'users' : 'groups', x.id]}>{x.name || x.id}</Link>], ['Kind', x => x.type === 'user' ? 'Person' : 'Group'],
        ['Until', x => <When at={x.expires_at} none="always" />], ['From', x => x.source || 'by hand'],
        ['', x => members && <Button tone="danger" onClick={() => act(() => api('DELETE', path + p`/members/${x.type}/${x.id}` + '?relation=' + encodeURIComponent(x.relation)))}>Remove</Button>]]} />
    </Panel>
    <Panel title="Access"><Row>{can('tenant:access.read') && <><Link to={['assignments', 'group', id]}>Assign a role to its members</Link><Link to={['explorer', 'graph', 'group', id]}>Show the graph</Link></>}</Row><p className="small">ID <code>{id}</code></p></Panel>
  </>;
}

/** Everybody's sessions. */
export const AllSessions = () => <>
  <Head title="Sessions" lead="Who is signed in now. Ending a session also ends its tokens, and tells the applications that registered for it." />
  <Pages<SessionRow> path="sessions" name="Sessions" none="Nobody is signed in." cols={[['Who', s => <Link to={['users', s.user_id]}>{s.username}</Link>], ['Device', s => <Device of={s} />], ['Address', s => s.ip], ['Signed in', s => <When at={s.auth_time} />], ['Last seen', s => <Ago at={s.last_seen_at} />],
    ['Assurance', s => <><Tag tone={s.aal > 1 ? 'good' : undefined}>{'level ' + s.aal}</Tag><Tags of={s.amr} />{s.risk > 0 && <Tag tone="warn">{'risk ' + s.risk}</Tag>}</>],
    ['', s => can('tenant:users.write') && <Button tone="danger" onClick={() => sureThen('End this session?', s.username + ' has to sign in again there.', 'End it', () => api('DELETE', p`users/${s.user_id}/sessions/${s.id}`))}>End</Button>]]} />
</>;
