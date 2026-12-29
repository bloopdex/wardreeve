// Roles, who holds them, requests, reviews, and analysis.
import { useState } from 'react';
import { api, can, canAll, get, go, me, node, p, readScope, refresh, scopeText, tuple, useData, words, type Paged } from './lib';
import type { AssignmentRow, Finding, Request, Review, ReviewItem, Role, SoDRule } from './types';
import { Requests } from './account';
import { Button, Head, Link, Load, Pages, Panel, Row, State, Table, Tabs, Tag, Tags, Wait, When, act, ask, askThen, attempt, sure, sureThen, toast } from './ui';

type Permissions = Record<string, Record<string, string>>;
const places: Record<string, string> = { tenant: 'In the organization', application: 'In applications', group: 'In groups' };

export function Roles() {
  const q = useData(() => Promise.all([get<Paged<Role>>('roles'), get<Permissions>('permissions'), can('tenant:access.read') ? get<Paged<SoDRule>>('sod-rules') : { items: [] as SoDRule[] }]));
  if (!q.data) return <><Head title="Roles" /><Wait on={q} /></>;
  const [{ items: roles }, permissions, { items: rules }] = q.data, write = canAll('tenant:roles.write');
  const edit = (r?: Role) => askThen({
    title: r ? 'Edit ' + r.name : 'New role', wide: true, form: [
      { name: 'name', label: 'Name', value: r?.name, required: true, help: r ? 'With another name you get a copy.' : 'Lower-case letters, digits, _ and -.' }, { name: 'description', label: 'Description', value: r?.description, max: 500 },
      ...Object.entries(permissions).map(([type, actions]) => ({
        name: 'on_' + type, label: places[type] ?? type, type: 'checks' as const, value: r?.permissions.filter(x => x.startsWith(type + ':')).map(x => x.slice(type.length + 1)),
        options: [{ value: '*', label: 'Everything here' }, ...Object.entries(actions).sort().map(([a, text]) => ({ value: a, label: <><code>{a}</code> {text}</> }))],
      })),
      { name: 'own', label: 'Over your applications’ objects', type: 'lines', value: r?.permissions.filter(x => !(x.split(':')[0]! in permissions)), help: 'One per line, as application.type:action, such as docs.document:read or docs.document:*.' },
      { name: 'includes', label: 'Also has everything of these roles', type: 'checks', value: r?.includes, options: roles.filter(x => x.name !== r?.name).map(x => x.name) },
      { name: 'requestable', label: 'People can ask for it', type: 'check', value: r?.settings.requestable }, { name: 'approvals', label: 'Approvals needed', type: 'number', value: r?.settings.approvals ?? 1 },
      { name: 'max_minutes', label: 'Longest time in minutes', type: 'number', value: r?.settings.max_minutes ?? 480 },
      { name: 'emergency', label: 'Can be taken at once in an emergency, and is looked at afterwards', type: 'check', value: r?.settings.emergency }],
    run: v => api('PUT', p`roles/${v.name}`, {
      description: v.description, includes: v.includes, permissions: [...Object.keys(permissions).flatMap(t => v['on_' + t].map((a: string) => t + ':' + a)), ...v.own],
      settings: v.requestable || v.emergency ? { requestable: v.requestable, approvals: v.requestable ? v.approvals : 0, max_minutes: v.max_minutes, emergency: v.emergency } : {},
    }),
  });
  const rule = () => askThen({
    title: 'New rule', run: v => api('POST', 'sod-rules', v),
    form: [{ name: 'name', label: 'Name', required: true, max: 200 }, { name: 'roles', label: 'Roles', type: 'checks', options: roles.map(r => r.name) }, { name: 'max_held', label: 'One person holds at most', type: 'number', min: 1, value: 1 }],
  });
  return <>
    <Head title="Roles" lead="A role is a set of permissions. It is given to a person or a group for everything or for one object, and reaches down to what lies inside.">{write && <Button tone="primary" onClick={() => edit()}>New role</Button>}</Head>
    <Table name="Roles" rows={roles} text={r => r.name + ' ' + r.description} cols={[
      ['Role', r => <><strong>{r.name}</strong> {r.builtin && <Tag>built in</Tag>}{r.settings.requestable && <Tag>can be asked for</Tag>}{r.settings.emergency && <Tag tone="warn">emergency</Tag>}<div className="small">{r.description}</div></>],
      ['Permissions', r => <Tags of={r.effective} />], ['Includes', r => <Tags of={r.includes} />],
      ['', r => <Row><Link to={['assignments', 'role', r.name]}>Who has it</Link>{write && !r.builtin && <><Button onClick={() => edit(r)}>Edit</Button>
        <Button tone="danger" onClick={() => sureThen('Delete the role ' + r.name + '?', 'This works only if nobody holds it.', 'Delete', () => api('DELETE', p`roles/${r.name}`))}>Delete</Button></>}</Row>]]} />
    <Panel title="Separation of duties" note="A rule says how many of its roles one person may hold at the same time. Assignments and requests that would break it are refused." actions={write && <Button onClick={rule}>New rule</Button>}>
      <Table name="Rules" rows={rules} none="There are no rules." cols={[['Rule', r => r.name], ['Roles', r => <Tags of={r.roles} />], ['At most', r => r.max_held],
        ['', r => write && <Button tone="danger" onClick={() => sureThen('Remove this rule?', r.name, 'Remove', () => api('DELETE', p`sod-rules/${r.id}`))}>Remove</Button>]]} />
    </Panel>
  </>;
}

export function Assignments([by, id = '']: string[]) {
  const query = by === 'role' ? { role: id } : by === 'user' || by === 'group' ? { subject_type: by, subject_id: id } : {};
  const assign = async (type: 'user' | 'group') => {
    const roles = await attempt(() => get<Paged<Role>>('roles'));
    if (!roles || roles === true) return;
    await askThen({
      title: 'Assign a role', submit: 'Assign', form: [
        { name: 'id', label: type === 'user' ? 'Username or email' : 'Name of the group', type, required: true, value: by === type ? id : '' },
        { name: 'role', label: 'Role', type: 'select', value: by === 'role' ? id : 'admin', options: roles.items.map(r => ({ value: r.name, label: r.name + (r.description ? ' – ' + r.description : '') })) },
        { name: 'scope', label: 'Where', value: 'tenant', required: true, help: '“tenant” for everything, or an object such as application:ID, group:ID or docs.folder:7.' }, { name: 'expires_at', label: 'Until (optional)', type: 'when' }],
      run: v => api('POST', 'assignments', { role: v.role, scope: readScope(v.scope), subject: type === 'user' ? { type, id: v.id } : { type, id: v.id, relation: 'member' }, expires_at: v.expires_at }),
    });
  };
  return <>
    <Head title="Role assignments" lead="Who holds which role, where, and until when."><Button tone="primary" onClick={() => assign('user')}>Assign to a person</Button><Button onClick={() => assign('group')}>Assign to a group</Button></Head>
    {by && <p>Only those of {by === 'role' ? <Tag>{id}</Tag> : by + ' ' + id}. <Link to={['assignments']}>Show all</Link></p>}
    <Pages<AssignmentRow> path="assignments" query={query} name="Assignments" none="Nobody holds a role here." cols={[
      ['Who', a => <Link to={[a.subject.type === 'user' ? 'users' : 'groups', a.subject.id]}>{a.name || a.subject.id}</Link>], ['Role', a => <Tag>{a.role}</Tag>], ['Where', a => scopeText(a.scope)], ['Until', a => <When at={a.expires_at} none="always" />], ['From', a => a.source || 'by hand'],
      ['', a => <Row><Link to={['explorer', 'whatif', tuple({ object: a.scope, relation: 'role.' + a.role, subject: a.subject })]}>What if?</Link>
        <Button tone="danger" onClick={() => sureThen('Take the role away?', (a.name || a.subject.id) + ' loses “' + a.role + '” on ' + scopeText(a.scope) + ' at once.', 'Take away', () => api('POST', 'assignments/remove', { role: a.role, scope: a.scope, subject: a.subject }))}>Take away</Button></Row>]]} />
  </>;
}

export function RequestsPage([state = 'pending']: string[]) {
  const decide = (r: Request, approve: boolean) => askThen({
    title: approve ? 'Approve this request?' : 'Refuse this request?', text: r.requester + ': ' + r.reason, danger: !approve, submit: approve ? 'Approve' : 'Refuse',
    form: [{ name: 'comment', label: 'Comment', max: 1000 }], run: v => api('POST', p`requests/${r.id}/decide`, { approve, comment: v.comment }),
  });
  const look = (r: Request) => askThen({
    title: 'Close this emergency', text: 'Say what the access was used for and whether that was right.', form: [{ name: 'comment', label: 'Result', type: 'textarea', required: true }], run: v => api('POST', p`requests/${r.id}/review`, v),
  });
  return <>
    <Head title="Requests for access" lead="Roles and single operations that people have asked for, and emergencies that somebody has to look at afterwards." />
    <Tabs now={state} list={[['Waiting', 'requests', 'pending'], ['Approved', 'requests', 'approved'], ['Emergencies to look at', 'requests', 'unchecked'], ['All', 'requests', 'all']]} />
    <Load of={() => get<Paged<Request>>('requests', state === 'unchecked' ? { unchecked: true } : { state: state === 'all' ? '' : state })} on={[state]}>{q =>
      <Requests list={q.items} none="There is nothing to do." actions={r => <>
        {r.state === 'pending' && r.requester_id !== me().user.id && <><Button tone="primary" onClick={() => decide(r, true)}>Approve</Button><Button tone="danger" onClick={() => decide(r, false)}>Refuse</Button></>}
        {r.state === 'approved' && <Button tone="danger" onClick={() => act(() => api('POST', p`requests/${r.id}/end`))}>End</Button>}
        {r.kind === 'emergency' && !r.reviewed_at && r.requester_id !== me().user.id && <Button onClick={() => look(r)}>Looked at</Button>}</>} />}</Load>
  </>;
}

export function Reviews([id]: string[]) {
  if (id) return <OneReview id={id} />;
  const start = async () => {
    const roles = await attempt(() => get<Paged<Role>>('roles'));
    if (!roles || roles === true) return;
    const r = await ask<Review>({
      title: 'Start a review', text: 'Everybody’s access is listed as it is now. Entries that are withdrawn are removed when the review is closed.', submit: 'Start', form: [
        { name: 'name', label: 'Name', required: true, value: 'Review ' + new Date().toISOString().slice(0, 7) }, { name: 'due_at', label: 'To be done by', type: 'when', required: true, value: new Date(Date.now() + 14 * 864e5) },
        { name: 'role', label: 'Only this role', type: 'select', options: [{ value: '', label: 'every role' }, ...roles.items.map(r => r.name)] }, { name: 'group', label: 'Only this group’s members', type: 'group' },
        { name: 'stale_days', label: 'Only people who have not been here for so many days (0: everybody)', type: 'number', value: 0 }, { name: 'drop_unseen', label: 'Remove what nobody has decided about when it closes', type: 'check' }],
      run: v => api('POST', 'reviews', { name: v.name, due_at: v.due_at, filter: { role: v.role, group: v.group, stale_days: v.stale_days, drop_unseen: v.drop_unseen } }),
    });
    if (r) go('reviews', r.id);
  };
  return <>
    <Head title="Access reviews" lead="Go through who has what, keep what is needed, and withdraw the rest.">{can('tenant:reviews.write') && <Button tone="primary" onClick={start}>Start a review</Button>}</Head>
    <Load of={() => get<Paged<Review>>('reviews')}>{q => <Table name="Reviews" rows={q.items} none="No review has been started." cols={[['Name', r => <Link to={['reviews', r.id]}>{r.name}</Link>], ['Open', r => r.open + ' of ' + r.items], ['Due', r => <When at={r.due_at} />],
      ['State', r => r.closed_at ? <Tag>closed</Tag> : <Tag tone={new Date(r.due_at) < new Date() ? 'bad' : 'warn'}>open</Tag>]]} />}</Load>
  </>;
}

function Verdict({ review, x, open }: { review: string; x: ReviewItem; open: boolean }) {
  const [keep, set] = useState(x.keep ?? null);
  const say = (keep: boolean) => attempt(async () => { await api('PUT', p`reviews/${review}/items/${x.n}`, { keep }); set(keep); });
  return <Row>{keep === null ? <Tag tone="warn">open</Tag> : keep ? <Tag tone="good">keep</Tag> : <Tag tone="bad">withdraw</Tag>}
    {open && <><Button onClick={() => say(true)}>Keep</Button><Button tone="danger" onClick={() => say(false)}>Withdraw</Button></>}</Row>;
}

function OneReview({ id }: { id: string }) {
  const q = useData(() => get<Review>(p`reviews/${id}`), id);
  if (!q.data) return <><Head title="Review" up={['Access reviews', 'reviews']} /><Wait on={q} /></>;
  const r = q.data, open = !r.closed_at && can('tenant:reviews.write');
  const close = async () => {
    const v = await sure('Close the review?', 'What was withdrawn is removed now' + (r.filter.drop_unseen ? ', and so is what is still open.' : '. What is still open stays.'), 'Close it', () => api('POST', p`reviews/${id}/close`));
    if (v) { toast(v.removed + ' entries were removed.'); refresh(); }
  };
  return <>
    <Head title={r.name} up={['Access reviews', 'reviews']} lead={<>{r.open} of {r.items} entries are open. Due <When at={r.due_at} />.</>}>{open && <Button tone="primary" onClick={close}>Close the review</Button>}</Head>
    <progress max={r.items || 1} value={r.items - r.open} aria-label="Decided" />
    <Pages<ReviewItem> path={p`reviews/${id}/items`} name="Entries" none="Nothing matched." cols={[['Who', x => x.name || node(x.tuple.subject)], ['Has', x => <code>{x.tuple.relation.replace('role.', '')}</code>], ['On', x => scopeText(x.tuple.object)], ['Last here', x => <When at={x.last_used} />],
      ['', x => <Verdict key={x.n} review={id} x={x} open={open} />]]} />
  </>;
}

export function Analysis() {
  const remove = (f: Finding) => f.tuple && f.kind !== 'privileged' && canAll('tenant:access.write') && f.tuple.relation.startsWith('role.') && <Row><Link to={['explorer', 'whatif', tuple(f.tuple)]}>What if?</Link>
    <Button tone="danger" onClick={() => sureThen('Take this role away?', tuple(f.tuple!), 'Take away', () => api('POST', 'assignments/remove', { role: f.tuple!.relation.slice(5), scope: f.tuple!.object, subject: f.tuple!.subject }))}>Take away</Button></Row>;
  return <>
    <Head title="Analysis" lead="Access that is unused, redundant or in conflict, and ways in which someone could gain more than they have." />
    <Load of={() => get<Paged<Finding>>('analysis')}>{q => <Table name="Findings" rows={q.items} none="Nothing stands out." text={f => f.kind + ' ' + f.name + ' ' + f.detail} cols={[
      ['Level', f => <State of={f.level} />], ['Kind', f => words(f.kind)], ['Who', f => f.name || f.subject], ['What', f => f.detail], ['', remove]]} />}</Load>
  </>;
}
