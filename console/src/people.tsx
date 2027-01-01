// Users, service accounts, groups and sessions.
import { useState } from 'react';
import { relationWord, word, api, at, called, can, canAll, get, go, newcomers, p, plain, refresh, useData, type Newcomer, type Paged } from './lib';
import type { AssignmentRow, Delegation, Factors, Group, ImportedItem, Member, Session, SessionRow, User, UserAccess, UserImported } from './types';
import { Confirmed, Delegations, Device, Methods, Sessions, Source, Tokens, languageField, lasting } from './account';
import { Events } from './events';
import { ID, Named, RoleName, Thing, Values } from './names';
import { Facets, groups, people, useModels, Value, type Common } from './select';
import { Ago, Avatar, Button, Empty, Facts, Go, Head, Lead, Link, Menu, Pages, Panel, Search, Segments, State, Table, Tag, Technical, Wait, When, act, ask, askThen, attempt, reveal, sure, sureThen, toast, type Action, type Field } from './ui';
import { autonym, comma, languages, tr, trn } from './i18n.ts';
import { each } from './pure.ts';

/** Attributes, with those that the policies of applications know as suggestions. */
function KnownFacets({ name, value }: { name: string; value?: Record<string, unknown> }) {
  const q = useModels();
  return <Facets name={name} value={value} known={Object.assign({}, ...(q.data ?? []).map(x => x.model.principal))} />;
}
const attributes = (value?: Record<string, unknown>): Field => ({ name: 'attributes', label: tr`Attributes`, type: 'own', parts: true, help: tr`Facts that policies can use, such as the department or a clearance level. A change can give or take access.`, view: (c: Common) => <KnownFacets name={c.name} value={value} /> });

const userForm = (u: User | null, service: boolean): (Field | false)[] => [
  (!u || called(u) === u.username) && { name: 'username', label: tr`Username`, value: u?.username, required: true, max: 128, help: service ? tr`Such as nightly-export.` : undefined },
  { name: 'name', label: service ? tr`Purpose` : tr`Name`, value: u?.name, max: 200, help: service ? tr`What the account is for.` : undefined },
  !service && { name: 'email', label: tr`Email`, type: 'email', value: u?.email },
  !service && { name: 'phone', label: tr`Phone`, value: u?.phone, placeholder: '+4930123456' },
  !service && languages.length > 1 && { ...languageField(u?.language, tr`Not known`), help: tr`Of the mails they get. They can change it themselves.` },
  can('tenant:users.attributes') && attributes(u?.attributes),
];
const clean = (v: Record<string, any>) => { for (const k of ['email', 'phone']) if (v[k] === '') v[k] = null; return v; };

const shown = (u: User) => u.name || called(u), kindOf = (u: User) => u.kind === 'service' ? 'service' as const : 'user' as const;
async function make(service: boolean) {
  const u = await ask({
    title: service ? tr`Create a service account` : tr`Add a user`, submit: service ? tr`Create` : tr`Add user`, form: [...userForm(null, service), !service && { name: 'invite', label: tr`Send an invitation`, type: 'check', value: true, help: tr`They choose themselves how they sign in. Otherwise you set a temporary password.` }],
    run: ({ invite, ...v }) => {
      clean(v);
      if (!v.email) delete v.email;
      if (!v.phone) delete v.phone;
      return api('POST', 'users', { ...v, kind: service ? 'service' : 'human', status: invite ? 'invited' : 'active' });
    }, done: service ? tr`The service account was created.` : tr`The user was added.`,
  });
  if (u?.link) await reveal(tr`Invitation link`, tr`Give this link to ${called(u)}. It works once, for three days.`, u.link);
  if (u) go('users', u.id);
}
export const newUser = () => make(false);
export const newService = () => make(true);

/** Brings accounts from another system. All of them are tried before the first is made. */
async function bring() {
  const list = await ask<Newcomer[]>({
    title: tr`Import users`, submit: tr`Check`, wide: true,
    text: tr`From another system or a spreadsheet: CSV with the names of the columns in the first line, or JSON. username is required; name, email, email_verified, phone, status, attributes.department and others can follow. With password_hash people keep their passwords.`,
    form: [{ name: 'list', label: tr`Users`, type: 'own', parts: true, view: (c: Common) => <Listed name={c.name} /> }],
    run: ({ list }) => newcomers(list ?? ''),
  });
  if (!list) return;
  const send = async (dry_run: boolean) => {
    const out: ImportedItem[] = [];
    for (let i = 0; i < list.length; i += 100) try { out.push(...(await api<UserImported>('POST', 'users/import', { users: list.slice(i, i + 100), dry_run })).items); } catch (x) {
      if (dry_run || !i) throw x;
      out.push(...list.slice(i).map(u => ({ username: String(u.username ?? ''), error: (x as Error).message }))); // those before are there already, and one has to know which
      break;
    }
    return out;
  };
  const refused = (l: ImportedItem[]) => <Table name={tr`Refused`} rows={l.filter(x => x.error)} none={null} cols={[[tr`User`, x => <span className="name">{x.username || tr`No name`}</span>], [tr`Why not`, x => x.error]]} />;
  const tried = await attempt(() => send(true));
  if (!tried || tried === true) return;
  const good = tried.filter(x => !x.error).length, bad = tried.length - good;
  if (!good) { await ask({ title: tr`Nobody can be imported`, submit: tr`Close`, wide: true, body: refused(tried) }); return; }
  const done = await ask<ImportedItem[]>({
    title: trn(good, 'Import # user?', 'Import # users?'), submit: tr`Import`, wide: true, text: bad ? trn(bad, '# user will be left out. You can correct and import them later.', '# users will be left out. You can correct and import them later.') : tr`Nothing speaks against it. Nobody is told by email.`, body: bad > 0 && refused(tried), run: () => send(false),
  });
  if (!done) return;
  const made = done.filter(x => !x.error).length;
  if (made < good) await ask({ title: trn(made, '# user imported', '# users imported'), submit: tr`Close`, wide: true, body: refused(done) }); else toast(trn(made, '# user imported.', '# users imported.'));
  refresh();
}
function Listed({ name }: { name: string }) {
  const [text, set] = useState('');
  return <><Value name={name} value={text} problem={text.trim() ? undefined : tr`Choose a file, or paste its content.`} />
    <input type="file" aria-label={tr`File with users`} accept=".csv,.json,.jsonl,.ndjson,.txt" onChange={async ev => { const f = ev.target.files?.[0]; if (f) set(await f.text()); }} />
    <textarea className="code-text" rows={10} aria-label={tr`Content`} placeholder={tr`username,name,email,email_verified
ada,Ada Lovelace,ada@example.com,true`} value={text} onChange={ev => set(ev.target.value)} /></>;
}

/** What one can do with an account, in its row and on its page. */
function doings(u: User): Action[] {
  const path = p`users/${u.id}`, name = called(u), service = u.kind === 'service';
  if (!can('tenant:users.write')) return [];
  return [
    { name: tr`Edit`, icon: 'edit', run: async () => {
      const now = await attempt(() => get<User>(path)); // as it is now, and not as the list had it
      if (now && now !== true) await askThen({ title: tr`Edit ${name}`, form: userForm(now, service), run: v => api('PATCH', path, clean(v), undefined, now), done: tr`The changes were saved.` });
    } },
    u.status === 'suspended' ? { name: tr`Activate`, icon: 'power', run: () => act(() => api('PATCH', path, { status: 'active' }), tr`The account is active.`) }
      : { name: tr`Suspend`, icon: 'power', run: () => sureThen(tr`Suspend ${name}?`, <>{tr`All sessions and tokens end at once. The account and its access stay until you activate it again.`} {lasting}</>, tr`Suspend`, () => api('PATCH', path, { status: 'suspended' }), tr`${name} is suspended.`) },
    { name: u.valid_until ? tr`Change the end date` : tr`Set an end date`, icon: 'clock', run: () => askThen({ title: tr`End of ${name}`, text: tr`The account is suspended then, by itself, and all its sessions end. For contractors, guests and trials.`, form: [{ name: 'valid_until', label: tr`Ends on`, type: 'when', value: u.valid_until, help: tr`Empty: the account has no end.` }], run: v => api('PATCH', path, { valid_until: v.valid_until ?? null }), done: tr`The changes were saved.` }) },
    { name: tr`Delete`, icon: 'trash', danger: true, run: async () => { if (await sure(tr`Delete ${name}?`, tr`The account, its access and its personal data are erased for good.`, tr`Delete`, () => api('DELETE', path), tr`${name} was deleted.`)) { go(service ? 'services' : 'users'); refresh(); } } },
  ];
}

export const Users = ([id, ...rest]: string[]) => id && id !== 'search' ? <Person id={id} tab={rest[0]} /> : <People kind="human" search={rest[0]} state={rest[1]} />;
export const Services = ([, search, state]: string[]) => <People kind="service" search={search} state={state} />;

function People({ kind, search: begun = '', state: first = '' }: { kind: 'human' | 'service'; search?: string; state?: string }) {
  const service = kind === 'service', title = service ? tr`Service accounts` : tr`Users`, place = service ? 'services' : 'users', write = can('tenant:users.write'), [search, look] = useState(begun), [status, only] = useState(first);
  const to = (q: string, s: string) => at(place, ...(q || s ? ['search', q, ...(s ? [s] : [])] : []));
  const add = write && <Button tone="primary" icon="plus" onClick={service ? newService : newUser}>{service ? tr`New service account` : tr`Add user`}</Button>, several = write && !service && canAll('tenant:users.write') && <Button onClick={bring}>{tr`Import`}</Button>;
  return <>
    <Head title={title} lead={service ? tr`Accounts for programs that act for themselves. An application client that acts for itself has one of its own.` : tr`Everyone in this organization, whether added here, by your directory, or at their first sign-in.`}>{several}{add}</Head>
    <div className="toolbar"><Search label={service ? tr`Search by name` : tr`Search by name, username or email`} value={search} to={q => to(q, status)} change={look} />
      <Segments label={tr`Status`} now={status} set={s => { only(s); history.replaceState(null, '', to(search, s)); }} list={[['', tr`All`], ['active', tr`Active`], ...(service ? [] : [['invited', tr`Invited`] as [string, string]]), ['suspended', tr`Suspended`]]} /></div>
    <Pages<User> path="users" query={{ search, kind, status }} name={title} called={shown} menu={u => [{ name: tr`Open`, icon: 'arrow', to: at('users', u.id) }, ...doings(u)]}
      none={search || status ? <Empty icon="search" title={tr`No matches`} action={<Button onClick={() => { look(''); only(''); history.replaceState(null, '', at(place)); refresh(); }}>{tr`Clear filters`}</Button>}>{search ? <>{tr`Nothing matches “${search}”${status && (' ' + tr`with this status`)}.`}</> : tr`Nobody has this status.`}</Empty>
        : <Empty icon={service ? 'services' : 'users'} title={service ? tr`No service accounts yet` : tr`No users yet`} action={add}>{service ? tr`Create one for a script or a server that calls the API with a token of its own.` : tr`Add the first person, or connect an identity provider so that people are created at their first sign-in.`}</Empty>}
      cols={[[service ? tr`Account` : tr`User`, u => <Lead mark={<Avatar name={shown(u)} kind={kindOf(u)} />} note={service ? u.name && called(u) : u.email || (u.name && called(u))}><Link to={['users', u.id]}>{service ? called(u) : shown(u)}</Link><ID of={u.id} /></Lead>],
        [tr`Status`, u => <State of={u.status} />], !service && [tr`Source`, u => u.managed_by === 'scim' ? tr`Directory` : 'Wardreeve'], service ? [tr`Created`, u => <When at={u.created_at} />] : [tr`Last sign-in`, u => <Ago at={u.last_login_at} />]]} />
  </>;
}

function Person({ id, tab = '' }: { id: string; tab?: string }) {
  const path = p`users/${id}`;
  const q = useData(async () => {
    const u = await get<User>(path), see = can('tenant:access.read');
    return [u, ...await Promise.all([u.kind === 'service' ? null : get<Factors>(path + '/factors'), get<Paged<Session>>(path + '/sessions'), see ? get<UserAccess>(path + '/access') : null, see ? get<Paged<Delegation>>(path + '/delegations') : null])] as const;
  }, id);
  if (!q.data) return <><Head title={tr`User`} up={[tr`Users`, 'users']} /><Wait on={q} /></>;
  const [u, f, sessions, access, delegations] = q.data, write = can('tenant:users.write'), service = u.kind === 'service';
  const others = access?.relations.filter(t => !t.relation.startsWith('role.')) ?? [], inGroups = others.filter(t => t.object.type === 'group'), direct = others.filter(t => t.object.type !== 'group');
  const invite = async () => {
    const v = await attempt(() => api('POST', path + '/invite'));
    if (v?.link) await reveal(u.status === 'invited' ? tr`Invitation link` : tr`Recovery link`, tr`Give it to ${called(u)}. It works once.`, v.link);
    else if (v) refresh();
  };
  const [edit, ...more] = doings(u), assign = can('tenant:access.write') && <Go to={['assignments', 'user', id]} icon="plus">{tr`Assign role`}</Go>;
  const signin = f && <Panel title={tr`Sign-in methods`} actions={write && <Menu label={tr`Manage sign-in`} button={tr`Manage`} items={[
    { name: u.status === 'invited' ? tr`Send another invitation` : tr`Send a recovery link`, icon: 'send', run: invite },
    { name: tr`Set a temporary password`, icon: 'keys', run: () => askThen({
      title: tr`Set a temporary password`, text: tr`All sessions end, and ${called(u)} has to choose a new password at the next sign-in.`,
      form: [{ name: 'password', label: tr`Password`, type: 'password', required: true, autocomplete: 'new-password' }], run: v => api('PUT', path + '/password', v), done: tr`The temporary password is set.`,
    }) },
    { name: tr`Remove passkeys and second factors`, icon: 'trash', danger: true, run: () => sureThen(tr`Remove all passkeys and second factors?`, tr`Do this only after you have made sure who is asking. All sessions end.`, tr`Remove them`, () => api('DELETE', path + '/factors'), tr`They were removed.`) }]} />}>
    <Facts list={[[tr`Passkeys`, f.passkeys.length ? f.passkeys.map(k => k.name).join(comma) : <span className="none">{tr`None`}</span>], [tr`Password`, f.password ? <>{tr`Set ${<When at={f.password_changed_at} />}`}{f.must_change && <> <Tag tone="warn">{tr`Temporary`}</Tag></>}</> : <span className="none">{tr`None`}</span>],
      [tr`Authenticator apps`, f.totps.length || <span className="none">{tr`None`}</span>], [tr`Recovery codes`, f.recovery_codes_left ? trn(f.recovery_codes_left, '# code left', '# codes left') : <span className="none">{tr`None`}</span>], ...(access?.identities.map((x): [string, React.ReactNode] => [x.connection, <>{tr`Connected ${<When at={x.created_at} />}`}<ID of={x.subject} /></>]) ?? [])]} /></Panel>;
  const parts: Record<string, () => React.ReactNode> = {
    '': () => <div className="split">
      <Panel title={tr`Profile`}><Facts list={[service ? [tr`Purpose`, u.name] : [tr`Name`, u.name], [tr`Username`, called(u)], !service && [tr`Email`, u.email && <>{u.email} <Confirmed u={u} /></>], !service && [tr`Phone`, u.phone], !service && u.language && [tr`Language`, autonym(u.language)], [tr`Created`, <When at={u.created_at} />], !service && [tr`Last sign-in`, <When at={u.last_login_at} />], u.valid_until && [tr`Ends`, <When at={u.valid_until} />],
        [tr`Source`, u.managed_by === 'scim' ? tr`Your directory (SCIM)` : 'Wardreeve'], ...(Object.keys(u.attributes ?? {}).length > 0 ? [[tr`Attributes`, <Values of={u.attributes} />] as [string, React.ReactNode]] : [])]} />
        <Technical of={{ ID: u.id, 'External ID': u.external_id, Attributes: u.attributes }} /></Panel>
      <div>{signin}{access && <Panel title={tr`Access`} actions={<Go tone="quiet" to={['users', id, 'access']}>{tr`View all`}</Go>}><Facts list={[[tr`Roles`, access.roles.length ? <>{access.roles.slice(0, 5).map((r, i) => <span key={i}>{i > 0 && comma}<RoleName of={r.role} link /></span>)}{access.roles.length > 5 && ' ' + trn(access.roles.length - 5, 'and # more', 'and # more')}</> : <span className="none">{tr`No roles`}</span>], [tr`Groups`, inGroups.length ? <>{inGroups.slice(0, 5).map((t, i) => <span key={i}>{i > 0 && comma}<Named of={t.object} /></span>)}{inGroups.length > 5 && ' ' + tr`and ${inGroups.length - 5} more`}</> : <span className="none">{tr`No groups`}</span>]]} /></Panel>}</div>
    </div>,
    access: () => access && <>
      <Panel title={tr`Roles`} note={tr`Held directly or through a group.`} actions={<><Go to={['explorer', 'person', id]} icon="explorer">{tr`Everything they can access`}</Go>{assign}</>}>
        <Table name={tr`Roles`} rows={access.roles} none={<Empty icon="roles" title={tr`No roles`} action={assign}>{tr`${called(u)} holds no role, directly or through a group.`}</Empty>} cols={[[tr`Role`, r => <span className="name"><RoleName of={r.role} link /></span>], [tr`Applies to`, r => <Thing of={r.scope} />], [tr`Allows`, r => r.permissions.includes('*:*') ? <Tag tone="warn">{tr`Everything`}</Tag> : trn(r.permissions.length, '# permission', '# permissions')]]} /></Panel>
      <Panel title={tr`Groups`}><Table name={tr`Groups`} rows={inGroups} none={tr`Not a member of any group.`} cols={[[tr`Group`, t => <span className="name"><Named of={t.object} /></span>], [tr`Membership`, t => relationWord(t.relation)], [tr`Expires`, t => <When at={t.expires_at} />], [tr`Source`, t => <Source of={t.source} />]]} /></Panel>
      {direct.length > 0 && <Panel title={tr`Relationships`} note={tr`What applications say about this account.`}><Table name={tr`Relationships`} rows={direct} cols={[[tr`Object`, t => <span className="name"><Thing of={t.object} /></span>], [tr`Relation`, t => relationWord(t.relation)], [tr`Expires`, t => <When at={t.expires_at} />], [tr`Source`, t => <Source of={t.source} />]]} /></Panel>}
      {delegations && delegations.items.length > 0 && <Panel title={tr`Delegations`}><Delegations list={delegations.items} end={d => api('DELETE', p`delegations/${d.id}`)} mine={() => can('tenant:access.write')} /></Panel>}</>,
    tokens: () => <Tokens path={path + '/tokens'} />,
    sessions: () => <Panel title={tr`Active sessions`} actions={write && sessions.items.length > 0 && <Button tone="danger" onClick={() => sureThen(tr`End all sessions?`, tr`${called(u)} is signed out everywhere, in applications too.`, tr`End all`, () => api('DELETE', path + '/sessions'), tr`All sessions have ended.`)}>{tr`End all`}</Button>}>
      <Sessions list={sessions.items} end={s => api('DELETE', path + p`/sessions/${s}`)} /></Panel>,
    activity: () => <Events path="audit" query={{ target: 'user:' + id, limit: 25 }} />,
  };
  const now = parts[tab] ? tab : '';
  return <>
    <Head name={called(u)} mark={<Avatar name={shown(u)} kind={kindOf(u)} big />} title={service ? called(u) : shown(u)} state={<State of={u.status} />} lead={service ? u.name : u.name ? [called(u), u.email !== called(u) && u.email].filter(Boolean).join(' · ') : u.email} up={service ? [tr`Service accounts`, 'services'] : [tr`Users`, 'users']}
      tabs={{ now: now || id, list: [[tr`Overview`, 'users', id], access && [tr`Access`, 'users', id, 'access'], service ? [tr`API tokens`, 'users', id, 'tokens'] : [tr`Sessions`, 'users', id, 'sessions'], can('tenant:audit.read') && [tr`Activity`, 'users', id, 'activity']] }}>
      {edit && <Button onClick={edit.run!}>{edit.name}</Button>}<Menu label={tr`More actions for ${called(u)}`} items={more} /></Head>
    {u.managed_by === 'scim' && <p className="notice">{tr`Your directory (SCIM) keeps this account up to date. Changes made here may be overwritten.`}</p>}
    {parts[now]!()}
  </>;
}

// ------------------------------------------------------------------ groups

const kinds = [{ value: 'group', label: tr`Group` }, { value: 'team', label: tr`Team` }, { value: 'department', label: tr`Department` }, { value: 'organization', label: tr`Organization` }];
const groupForm = (g?: Group): Field[] => [{ name: 'name', label: tr`Name`, value: g?.name, required: true, max: 200 }, { name: 'kind', label: tr`Kind`, type: 'select', options: kinds, value: g?.kind ?? 'group' },
  { name: 'description', label: tr`Description`, type: 'textarea', rows: 2, value: g?.description, max: 1000 }, { ...attributes(g?.attributes), help: undefined }];
export async function newGroup() {
  const g = await ask<Group>({ title: tr`Create a group`, submit: tr`Create group`, form: groupForm(), run: v => api('POST', 'groups', v), done: tr`The group was created. Now add its members.` });
  if (g) go('groups', g.id);
}
const groupDoings = (g: Group): Action[] => canAll('tenant:groups.write') ? [{ name: tr`Edit`, icon: 'edit', run: async () => {
  const now = await attempt(() => get<Group>(p`groups/${g.id}`));
  if (now && now !== true) await askThen({ title: tr`Edit ${g.name}`, form: groupForm(now), run: v => api('PATCH', p`groups/${g.id}`, v, undefined, now), done: tr`The changes were saved.` });
} },
  { name: tr`Delete`, icon: 'trash', danger: true, run: async () => { if (await sure(tr`Delete ${g.name}?`, tr`Members lose everything they had through this group.`, tr`Delete`, () => api('DELETE', p`groups/${g.id}`), tr`${g.name} was deleted.`)) { go('groups'); refresh(); } } }] : [];

export function Groups([id, search]: string[]) { return id && id !== 'search' ? <OneGroup id={id} /> : <GroupList begun={search} />; }
function GroupList({ begun = '' }: { begun?: string }) {
  const [search, look] = useState(begun), add = canAll('tenant:groups.write') && <Button tone="primary" icon="plus" onClick={newGroup}>{tr`New group`}</Button>;
  return <>
    <Head title={tr`Groups`} lead={tr`Teams, departments and other sets of people. Members can do whatever their group can, and so can members of groups inside it.`}>{add}</Head>
    <div className="toolbar"><Search label={tr`Search groups`} value={search} to={q => at('groups', ...(q ? ['search', q] : []))} change={look} /></div>
    <Pages<Group> path="groups" query={{ search }} name={tr`Groups`} called={g => g.name} menu={g => [{ name: tr`Open`, icon: 'arrow', to: at('groups', g.id) }, ...groupDoings(g)]}
      none={search ? <Empty icon="search" title={tr`No matches`}>{tr`No group matches “${search}”.`}</Empty> : <Empty icon="groups" title={tr`No groups yet`} action={add}>{tr`Give roles to a group instead of to each person: whoever joins has them, whoever leaves loses them.`}</Empty>}
      cols={[[tr`Group`, g => <Lead mark={<Avatar name={g.name} kind="group" />} note={g.description}><Link to={['groups', g.id]}>{g.name}</Link></Lead>], [tr`Kind`, g => word(g.kind)], [tr`Source`, g => g.managed_by === 'scim' ? tr`Directory` : plain(g.managed_by || 'wardreeve')], [tr`Changed`, g => <Ago at={g.updated_at} />]]} />
  </>;
}

function OneGroup({ id }: { id: string }) {
  const path = p`groups/${id}`, q = useData(() => Promise.all([get<Group>(path), can('tenant:access.read') ? get<Paged<AssignmentRow>>('assignments', { subject_type: 'group', subject_id: id, limit: 500 }) : null]), id);
  if (!q.data) return <><Head title={tr`Group`} up={[tr`Groups`, 'groups']} /><Wait on={q} /></>;
  const [g, held] = q.data, write = canAll('tenant:groups.write'), members = write || can('group:members.write', 'group:' + id), off = (x: Member) => api('DELETE', path + p`/members/${x.type}/${x.id}` + '?relation=' + encodeURIComponent(x.relation));
  const add = (type: 'user' | 'group') => askThen({
    title: type === 'user' ? tr`Add members` : tr`Add groups as members`, text: type === 'group' && tr`All their members become members here too.`, submit: tr`Add`,
    form: [{ name: 'ids', label: type === 'user' ? tr`People` : tr`Groups`, type: 'pick', from: type === 'user' ? people() : groups, many: true, required: true, help: tr`Type a part of the name. You can choose several.` }, { name: 'expires_at', label: tr`Ends on (optional)`, type: 'when' }],
    run: async v => { for (const m of v.ids) await api('PUT', path + p`/members/${type}/${m}`, { relation: 'member', expires_at: v.expires_at }); return true; }, done: tr`The members were added.`,
  });
  const adding = members && <Button tone="primary" icon="plus" onClick={() => add('user')}>{tr`Add members`}</Button>, [edit, ...more] = groupDoings(g);
  return <>
    <Head name={g.name} mark={<Avatar name={g.name} kind="group" big />} title={g.name} state={<Tag>{word(g.kind)}</Tag>} lead={g.description} up={[tr`Groups`, 'groups']}>
      {edit && <Button onClick={edit.run!}>{tr`Edit`}</Button>}<Menu label={tr`More actions for the group`} items={[{ name: tr`Show as a graph`, icon: 'explorer', to: at('explorer', 'graph', 'group', id) }, ...more]} /></Head>
    {g.managed_by === 'scim' && <p className="notice">{tr`Your directory (SCIM) keeps this group up to date.`}</p>}
    <Panel title={tr`Members`} actions={members && <><Button onClick={() => add('group')}>{tr`Add groups`}</Button>{adding}</>}>
      <Pages<Member> path={path + '/members'} query={{ limit: 100 }} name={tr`Members`} none={<Empty icon="users" title={tr`No members yet`} action={adding}>{tr`Members get everything that is given to the group.`}</Empty>} text={x => x.name} bulk={[members && { name: tr`Remove`, danger: true, run: l => sureThen(tr`Remove ${l.length} from ${g.name}?`, tr`They lose what they had through this group.`, tr`Remove`, each(l, off)) }]}
        menu={x => [members && { name: tr`Remove from the group`, icon: 'trash', danger: true, run: () => act(() => off(x), tr`${x.name} was removed.`) }]} cols={[[tr`Member`, x => <Lead mark={<Avatar name={x.name} kind={x.type === 'group' ? 'group' : 'user'} />}><Named of={{ type: x.type, id: x.id }} /></Lead>, x => x.name], [tr`Kind`, x => x.type === 'user' ? tr`Person` : tr`Group`, x => x.type], [tr`Membership`, x => relationWord(x.relation), x => x.relation],
          [tr`Expires`, x => <When at={x.expires_at} />, x => x.expires_at ?? '9'], [tr`Source`, x => <Source of={x.source} />]]} />
    </Panel>
    {held && <Panel title={tr`Roles of this group`} note={tr`Every member has them.`} actions={can('tenant:access.write') && <Go to={['assignments', 'group', id]} icon="plus">{tr`Assign role`}</Go>}>
      <Table name={tr`Roles of the group`} rows={held.items} none={tr`This group has no role. It can still have relationships in applications.`} cols={[[tr`Role`, a => <span className="name"><RoleName of={a.role} link /></span>], [tr`Applies to`, a => <Thing of={a.scope} />], [tr`Expires`, a => <When at={a.expires_at} />]]} /></Panel>}
    {Object.keys(g.attributes ?? {}).length > 0 && <Panel title={tr`Attributes`}><Values of={g.attributes} /></Panel>}
    <Technical of={{ ID: g.id, 'External ID': g.external_id, Attributes: g.attributes }} />
  </>;
}

/** Everybody's sessions. */
export const AllSessions = () => <>
  <Head title={tr`Sessions`} lead={tr`Who is signed in now, here and in applications. Ending a session also ends its tokens and signs people out of applications that asked to be told.`}>
    {can('tenant:settings.write') && <Button tone="danger" onClick={() => askThen({ title: tr`Sign out everybody?`, text: tr`For when something was stolen and nobody knows how much. Everybody except you has to sign in again, in applications too.`, danger: true,
      form: [{ name: 'api_tokens', label: tr`End all API tokens too`, type: 'check', help: tr`Programs and service accounts that use one stop working until they get a new one.` }], submit: tr`Sign out everybody`, run: v => api('DELETE', 'sessions' + (v.api_tokens ? '?api_tokens=true' : '')), done: tr`Everybody else is signed out.` })}>{tr`Sign out everybody`}</Button>}
  </Head>
  <Pages<SessionRow> path="sessions" name={tr`Sessions`} none={<Empty icon="sessions" title={tr`Nobody is signed in`} />} cols={[[tr`User`, s => <Lead mark={<Avatar name={s.username} />} note={s.ip}><Link to={['users', s.user_id]}>{s.username}</Link></Lead>], [tr`Device`, s => <Device of={s} />],
    [tr`Signed in with`, s => <><Methods of={s.amr} />{s.aal > 1 && <> <Tag>{tr`Two factors`}</Tag></>}{s.risk > 0 && <> <Tag tone="warn">{tr`Unusual`}</Tag></>}</>], [tr`Signed in`, s => <When at={s.auth_time} />], [tr`Last active`, s => <Ago at={s.last_seen_at} />],
    ['', s => can('tenant:users.write') && <Button onClick={() => sureThen(tr`End this session?`, tr`${s.username} has to sign in again there.`, tr`End session`, () => api('DELETE', p`users/${s.user_id}/sessions/${s.id}`), tr`The session has ended.`)}>{tr`End`}</Button>]]} />
</>;
