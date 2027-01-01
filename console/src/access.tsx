// Who holds which role, requests, reviews, and what stands out.
import { useState } from 'react';
import { api, at, can, canAll, get, go, me, p, plain, refresh, tuple, useData, type Paged } from './lib';
import type { AssignmentRow, Finding, Request, Review, ReviewItem } from './types';
import { Requests, Source } from './account';
import { Scope, Named, Party, Readable, RoleName, Thing } from './names';
import { together } from './places';
import { Select, Where, groups, roles, subjects, type Common } from './select';
import { Button, Day, Empty, Facts, Head, Lead, Link, Load, Pages, Row, Segments, State, Table, Tag, Technical, Wait, When, act, ask, askThen, attempt, many, sure, sureThen, toast } from './ui';

/** Who holds which role, all of them or those of one person, group or role. */
export function Assignments([by, id = '']: string[]) {
  const query = by === 'role' ? { role: id } : by === 'user' || by === 'group' ? { subject_type: by, subject_id: id } : {}, write = can('tenant:access.write');
  const one = by === 'user' || by === 'group' ? { id, type: by, name: '', value: by === 'user' ? { type: by, id } : { type: by, id, relation: 'member' } } : undefined;
  const assign = () => askThen({
    title: 'Assign a role', submit: 'Assign', done: 'The role is assigned.', form: [
      { name: 'who', label: 'People and groups', type: 'pick', from: subjects, many: true, required: true, value: one && [one], help: 'Every member of a group has its roles.' },
      { name: 'role', label: 'Role', type: 'pick', from: roles(), required: true, value: by === 'role' ? id : undefined },
      { name: 'where', label: 'Applies to', type: 'own', view: (c: Common) => <Where {...c} />, help: 'It also applies to everything inside.' }, { name: 'expires_at', label: 'Ends on (optional)', type: 'when' }],
    run: async v => { for (const subject of v.who) await api('POST', 'assignments', { role: v.role, scope: v.where, subject, expires_at: v.expires_at }); return true; },
  });
  const away = (l: AssignmentRow[]) => sureThen(l.length === 1 ? 'Remove this assignment?' : 'Remove ' + l.length + ' assignments?', l.length === 1 ? <><Named of={l[0]!.subject} plain /> will lose “<RoleName of={l[0]!.role} />” for <Thing of={l[0]!.scope} plain /> at once.</> : 'The people and groups lose these roles at once.', 'Remove',
    async () => { for (const a of l) await api('POST', 'assignments/remove', { role: a.role, scope: a.scope, subject: a.subject }); }, l.length === 1 ? 'The assignment was removed.' : l.length + ' assignments were removed.');
  const button = write && <Button tone="primary" icon="plus" onClick={assign}>Assign role</Button>;
  return <>
    <Head title={together('assignments') ? 'Roles' : 'Role assignments'} name="Role assignments" lead="Who holds which role, what it applies to, and until when." tabs={together('assignments')}>{button}</Head>
    <div className="toolbar"><div className="filter"><label className="sr" htmlFor="only-role">Role</label><Select key={'r' + by + id} id="only-role" name="" from={roles()} placeholder="Any role" value={by === 'role' ? id : undefined} change={v => v ? go('assignments', 'role', v) : by === 'role' && go('assignments')} /></div>
      <div className="filter"><label className="sr" htmlFor="only-who">Person or group</label><Select key={'w' + by + id} id="only-who" name="" from={{ ...subjects, type: by === 'group' ? 'group' : 'user' }} placeholder="Any person or group" value={one} change={v => v ? go('assignments', v.type, v.id) : one && go('assignments')} /></div></div>
    <Pages<AssignmentRow> path="assignments" query={query} name="Assignments" none={<Empty icon="roles" title={by ? 'No assignments match' : 'No role is assigned yet'} action={button}>Assign a role to a person or a group, for the whole organization or for one thing in it.</Empty>} called={a => plain(a.role) + ' of ' + a.name} bulk={[write && { name: 'Remove', danger: true, run: away }]}
      menu={a => [can('application:decisions.explain') && { name: 'Preview removing it', icon: 'explorer', to: at('explorer', 'whatif', tuple({ object: a.scope, relation: 'role.' + a.role, subject: a.subject })) }, write && { name: 'Remove assignment', icon: 'trash', danger: true, run: () => away([a]) }]} cols={[
        ['Person or group', a => <span className="name"><Named of={a.subject} /></span>], ['Role', a => <RoleName of={a.role} link />], ['Applies to', a => <Scope of={a.scope} />], ['Expires', a => <When at={a.expires_at} />], ['Source', a => <Source of={a.source} />]]} />
  </>;
}

const empties: Record<string, [string, string]> = { pending: ['No requests are waiting', 'Requests appear here when people ask for a role or a single operation that needs approval.'], unchecked: ['No emergencies to review', 'When someone uses emergency access, somebody else has to confirm afterwards that it was right.'], approved: ['No approved requests', 'Access that was approved and has not ended appears here.'] };
export function RequestsPage([state = 'pending']: string[]) {
  const decide = (r: Request, approve: boolean) => askThen({
    title: approve ? 'Approve this request?' : 'Deny this request?', text: r.requester + ': ' + r.reason, danger: !approve, submit: approve ? 'Approve' : 'Deny',
    form: [{ name: 'comment', label: 'Comment (optional)', max: 1000 }], run: v => api('POST', p`requests/${r.id}/decide`, { approve, comment: v.comment }), done: approve ? 'The request was approved.' : 'The request was denied.',
  });
  const look = (r: Request) => askThen({
    title: 'Review emergency access', text: 'Record what the access was used for and whether that was right.', submit: 'Complete review', form: [{ name: 'comment', label: 'Result', type: 'textarea', required: true }], run: v => api('POST', p`requests/${r.id}/review`, v), done: 'The review is recorded.',
  });
  const [title, note] = empties[state] ?? ['No requests yet', ''];
  return <>
    <Head title={together('requests') ? 'Governance' : 'Access requests'} name="Access requests" lead="Temporary access that people have asked for, and emergencies that need a second look." tabs={together('requests')} />
    <div className="toolbar"><Segments label="Status" now={state} list={[['pending', 'Waiting', at('requests', 'pending')], ['approved', 'Approved', at('requests', 'approved')], ['unchecked', 'Emergencies to review', at('requests', 'unchecked')], ['all', 'All', at('requests', 'all')]]} /></div>
    <Pages<Request> path="requests" query={state === 'unchecked' ? { unchecked: true, limit: 50 } : { state: state === 'all' ? '' : state, limit: 50 }} name="Requests" none={<Empty icon="governance" title={title}>{note}</Empty>} list={rows =>
      <Requests list={rows} none={<Empty icon="governance" title={title}>{note}</Empty>} actions={r => <>
        {r.state === 'pending' && r.requester_id !== me().user.id && <><Button onClick={() => decide(r, false)}>Deny</Button><Button tone="primary" onClick={() => decide(r, true)}>Approve</Button></>}
        {r.state === 'approved' && <Button tone="danger" onClick={() => act(() => api('POST', p`requests/${r.id}/end`), 'The access has ended.')}>End access</Button>}
        {r.kind === 'emergency' && !r.reviewed_at && r.requester_id !== me().user.id && <Button tone="primary" onClick={() => look(r)}>Review</Button>}</>} />} />
  </>;
}

const Progress = ({ of: r }: { of: Review }) => <span className="progress"><progress max={r.items || 1} value={r.items - r.open} aria-label={'Decided in ' + r.name} /><span>{r.items - r.open} of {r.items}</span></span>;
export function Reviews([id]: string[]) {
  if (id) return <OneReview id={id} />;
  const start = async () => {
    const r = await ask<Review>({
      title: 'Start an access review', text: 'Lists everybody’s access as it is now. Whatever you revoke is removed when the review is closed.', submit: 'Start review', form: [
        { name: 'name', label: 'Name', required: true, value: 'Review ' + new Date().toISOString().slice(0, 7) }, { name: 'due_at', label: 'Due', type: 'when', required: true, value: new Date(Date.now() + 14 * 864e5) },
        { name: 'role', label: 'Only this role (optional)', type: 'pick', from: roles() }, { name: 'group', label: 'Only members of this group (optional)', type: 'pick', from: groups },
        { name: 'stale_days', label: 'Only people who have been away for', unit: 'days', type: 'number', value: 0, help: '0 includes everybody.' }, { name: 'drop_unseen', label: 'Also remove what is undecided when it closes', type: 'check' }],
      run: v => api('POST', 'reviews', { name: v.name, due_at: v.due_at, filter: { role: v.role, group: v.group, stale_days: v.stale_days, drop_unseen: v.drop_unseen } }),
    });
    if (r) go('reviews', r.id);
  };
  const button = can('tenant:reviews.write') && <Button tone="primary" icon="plus" onClick={start}>Start review</Button>;
  return <>
    <Head title={together('reviews') ? 'Governance' : 'Access reviews'} name="Access reviews" lead="Go through who has what, keep what is needed, and revoke the rest." tabs={together('reviews')}>{button}</Head>
    <Pages<Review> path="reviews" query={{ limit: 50 }} name="Reviews" none={<Empty icon="governance" title="No access reviews yet" action={button}>A regular review finds access that people no longer need. Many standards ask for one every quarter.</Empty>} cols={[['Review', r => <span className="name"><Link to={['reviews', r.id]}>{r.name}</Link></span>], ['Decided', r => <Progress of={r} />], ['Due', r => <When at={r.due_at} />],
      ['Status', r => r.closed_at ? <Tag>Closed</Tag> : new Date(r.due_at) < new Date() ? <Tag tone="bad">Overdue</Tag> : <Tag tone="warn">Open</Tag>]]} />
  </>;
}

function Verdict({ review, x, open }: { review: string; x: ReviewItem; open: boolean }) {
  const [keep, set] = useState(x.keep ?? null);
  const say = (keep: boolean) => attempt(async () => { await api('PUT', p`reviews/${review}/items/${x.n}`, { keep }); set(keep); });
  return <Row>{keep === null ? !open && <Tag tone="warn">Undecided</Tag> : keep ? <Tag tone="good">Kept</Tag> : <Tag tone="bad">Revoked</Tag>}
    {open && <><Button disabled={keep === true} onClick={() => say(true)}>Keep</Button><Button tone="danger" disabled={keep === false} onClick={() => say(false)}>Revoke</Button></>}</Row>;
}

function OneReview({ id }: { id: string }) {
  const q = useData(() => get<Review>(p`reviews/${id}`), id);
  if (!q.data) return <><Head title="Review" up={['Access reviews', 'reviews']} /><Wait on={q} /></>;
  const r = q.data, open = !r.closed_at && can('tenant:reviews.write');
  const close = async () => {
    const v = await sure('Close the review?', 'What was revoked is removed now' + (r.filter.drop_unseen ? ', and so is what is still undecided.' : '. What is still undecided stays.'), 'Close review', () => api('POST', p`reviews/${id}/close`));
    if (v) { toast(many(v.removed, 'entry was', 'entries were') + ' removed.'); refresh(); }
  };
  const decide = (l: ReviewItem[], keep: boolean) => act(async () => { for (const x of l) await api('PUT', p`reviews/${id}/items/${x.n}`, { keep }); }, l.length + (keep ? ' will be kept.' : ' will be removed when the review closes.'));
  return <>
    <Head title={r.name} state={r.closed_at ? <Tag>Closed</Tag> : <Tag tone="warn">Open</Tag>} up={['Access reviews', 'reviews']} lead={<>Due <When at={r.due_at} /></>}>{open && <Button tone="primary" onClick={close}>Close review</Button>}</Head>
    <Facts list={[['Decided', <Progress of={r} />], ['Started by', <Party of={r.created_by.includes(':') ? r.created_by : 'user:' + r.created_by} />], r.filter.role && ['Only the role', <RoleName of={r.filter.role} link />], r.filter.group && ['Only members of', <Named of={{ type: 'group', id: r.filter.group }} />], !!r.filter.stale_days && ['Only people away for', r.filter.stale_days + ' days'], ['Undecided entries', r.filter.drop_unseen ? 'Are removed at the end' : 'Stay as they are']]} />
    <h2>Entries</h2>
    <Pages<ReviewItem> path={p`reviews/${id}/items`} name="Entries" none="Nothing matched the review’s filters." text={x => x.name} bulk={open ? [{ name: 'Keep', run: l => decide(l, true) }, { name: 'Revoke', danger: true, run: l => decide(l, false) }] : []} cols={[['Person or group', x => <span className="name"><Named of={x.tuple.subject} /></span>], ['Access', x => <Lead note={<Thing of={x.tuple.object} />}>{x.tuple.relation.startsWith('role.') ? <RoleName of={x.tuple.relation.slice(5)} link /> : plain(x.tuple.relation)}</Lead>], ['Last active', x => <Day at={x.last_used} />],
      ['', x => <Verdict key={x.n + '' + x.keep} review={id} x={x} open={open} />]]} />
  </>;
}

/** What is found, and what one does about it. */
const kinds: Record<string, [title: string, advice: string]> = {
  unused: ['Unused role', 'Remove it, or let people request it when they need it.'], redundant: ['Role that adds nothing', 'Remove it: nothing is lost.'], suspended_with_access: ['Access of a suspended account', 'Remove it if the person will not come back.'], empty_group: ['Role of an empty group', 'Whoever joins the group gets it. Remove it if that is not wanted.'],
  overprivileged: ['More than needed', 'Assign a smaller role instead.'], indirect_owner: ['Full control through a group', 'Make sure that everybody in the group should own the organization.'], dormant: ['Inactive account', 'Suspend the account, or remove its roles.'], self_service_role: ['Role without approval', 'Require at least one approval in the settings of the role.'],
  escalation_path: ['Way to more access', 'Whoever manages the group can let people in, including themselves.'], separation_of_duties: ['Conflicting roles', 'Remove one of the roles.'], contradiction: ['Given and blocked', 'Remove one of the two, so that it is clear what is meant.'], incomplete: ['Not everything was examined', ''],
};
export function Analysis() {
  const menu = (f: Finding) => f.tuple && f.kind !== 'privileged' && canAll('tenant:access.write') && f.tuple.relation.startsWith('role.') ? [{ name: 'Preview removing it', icon: 'explorer' as const, to: at('explorer', 'whatif', tuple(f.tuple)) },
    { name: 'Remove assignment', icon: 'trash' as const, danger: true, run: () => sureThen('Remove this assignment?', <><Named of={f.tuple!.subject} plain /> will lose “<RoleName of={f.tuple!.relation.slice(5)} />” for <Thing of={f.tuple!.object} plain /> at once.</>, 'Remove', () => api('POST', 'assignments/remove', { role: f.tuple!.relation.slice(5), scope: f.tuple!.object, subject: f.tuple!.subject }), 'The assignment was removed.') }] : [];
  return <>
    <Head title={together('analysis') ? 'Governance' : 'Access insights'} name="Access insights" lead="Access that is unused, redundant or conflicting, and ways in which someone could gain more than they have." tabs={together('analysis')} />
    <Load of={() => get<Paged<Finding>>('analysis')}>{q => <Table name="Findings" rows={q.items} none={<Empty icon="ok" title="Nothing stands out">No unused, redundant or conflicting access was found.</Empty>} text={f => (kinds[f.kind]?.[0] ?? f.kind) + ' ' + f.name + ' ' + f.detail} called={f => (kinds[f.kind]?.[0] ?? plain(f.kind)) + ', ' + f.name} menu={menu} cols={[
      ['Severity', f => <State of={f.level} />, f => ({ critical: 0, high: 0, warning: 1 }[f.level] ?? 2)], ['Finding', f => <Lead note={kinds[f.kind]?.[1]}>{kinds[f.kind]?.[0] ?? plain(f.kind)}</Lead>, f => f.kind], ['Concerns', f => <Party of={f.subject} />, f => f.name], ['Reason', f => <><Readable text={f.detail.replace(/\b[a-z]+(_[a-z]+)+\b/g, r => '“' + plain(r) + '”')} /><Technical of={{ Subject: f.subject, Relationship: f.tuple && tuple(f.tuple) }} /></>]]} />}</Load>
  </>;
}
