// Who holds which role, requests, reviews, and analysis.
import { useState } from 'react';
import { api, can, canAll, get, go, me, p, plain, refresh, tuple, useData, type Paged } from './lib';
import type { AssignmentRow, Finding, Request, Review, ReviewItem } from './types';
import { Requests, Source } from './account';
import { Named, Party, Readable, RoleName, Thing } from './names';
import { Select, Where, groups, roles, subjects, type Common } from './select';
import { Button, Facts, Head, Link, Load, Pages, Row, State, Table, Tabs, Tag, Technical, Wait, When, act, ask, askThen, attempt, sure, sureThen, toast } from './ui';

/** Who holds which role, all of them or those of one person, group or role. */
export function Assignments([by, id = '']: string[]) {
  const query = by === 'role' ? { role: id } : by === 'user' || by === 'group' ? { subject_type: by, subject_id: id } : {}, write = can('tenant:access.write');
  const one = by === 'user' || by === 'group' ? { id, type: by, name: '', value: by === 'user' ? { type: by, id } : { type: by, id, relation: 'member' } } : undefined;
  const assign = () => askThen({
    title: 'Give a role', submit: 'Give it', done: 'It holds from now on.', form: [
      { name: 'who', label: 'To whom', type: 'pick', from: subjects, many: true, required: true, value: one && [one], help: 'People, or groups: then every member has it.' },
      { name: 'role', label: 'Role', type: 'pick', from: roles(), required: true, value: by === 'role' ? id : undefined },
      { name: 'where', label: 'Where', type: 'own', view: (c: Common) => <Where {...c} />, help: 'It also counts for everything inside.' }, { name: 'expires_at', label: 'Until (optional)', type: 'when' }],
    run: async v => { for (const subject of v.who) await api('POST', 'assignments', { role: v.role, scope: v.where, subject, expires_at: v.expires_at }); return true; },
  });
  const away = (l: AssignmentRow[]) => sureThen(l.length === 1 ? 'Take the role away?' : 'Take ' + l.length + ' roles away?', l.length === 1 ? <><Named of={l[0]!.subject} plain /> lose “<RoleName of={l[0]!.role} />” for <Thing of={l[0]!.scope} plain /> at once.</> : 'Whoever holds them loses them at once.', 'Take away',
    async () => { for (const a of l) await api('POST', 'assignments/remove', { role: a.role, scope: a.scope, subject: a.subject }); }, l.length === 1 ? 'The role is taken away.' : l.length + ' roles are taken away.');
  return <>
    <Head title="Role assignments" lead="Who holds which role, where, and until when.">{write && <Button tone="primary" onClick={assign}>Give a role</Button>}</Head>
    <div className="row panel narrow"><div><label htmlFor="only-role">Only one role</label><Select key={'r' + by + id} id="only-role" name="" from={roles()} placeholder="Every role" value={by === 'role' ? id : undefined} change={v => v ? go('assignments', 'role', v) : by === 'role' && go('assignments')} /></div>
      <div><label htmlFor="only-who">Only one person or group</label><Select key={'w' + by + id} id="only-who" name="" from={{ ...subjects, type: by === 'group' ? 'group' : 'user' }} placeholder="Everybody" value={one} change={v => v ? go('assignments', v.type, v.id) : one && go('assignments')} /></div></div>
    <Pages<AssignmentRow> path="assignments" query={query} name="Assignments" none="Nobody holds a role here." text={a => a.name + ' ' + a.role} bulk={[write && { name: 'Take away', danger: true, run: away }]} cols={[
      ['Who', a => <Named of={a.subject} />], ['Role', a => <RoleName of={a.role} link />], ['Where', a => <Thing of={a.scope} />], ['Until', a => <When at={a.expires_at} none="always" />], ['From', a => <Source of={a.source} />],
      ['', a => <Row><Link to={['explorer', 'whatif', tuple({ object: a.scope, relation: 'role.' + a.role, subject: a.subject })]}>What if not?</Link>{write && <Button tone="danger" onClick={() => away([a])}>Take away</Button>}</Row>]]} />
  </>;
}

export function RequestsPage([state = 'pending']: string[]) {
  const decide = (r: Request, approve: boolean) => askThen({
    title: approve ? 'Approve this request?' : 'Refuse this request?', text: r.requester + ': ' + r.reason, danger: !approve, submit: approve ? 'Approve' : 'Refuse',
    form: [{ name: 'comment', label: 'Comment', max: 1000 }], run: v => api('POST', p`requests/${r.id}/decide`, { approve, comment: v.comment }), done: approve ? 'You have approved it.' : 'The request is refused.',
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
    const r = await ask<Review>({
      title: 'Start a review', text: 'Everybody’s access is listed as it is now. Entries that are withdrawn are removed when the review is closed.', submit: 'Start', form: [
        { name: 'name', label: 'Name', required: true, value: 'Review ' + new Date().toISOString().slice(0, 7) }, { name: 'due_at', label: 'To be done by', type: 'when', required: true, value: new Date(Date.now() + 14 * 864e5) },
        { name: 'role', label: 'Only this role (optional)', type: 'pick', from: roles() }, { name: 'group', label: 'Only this group’s members (optional)', type: 'pick', from: groups },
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
  const decide = (l: ReviewItem[], keep: boolean) => act(async () => { for (const x of l) await api('PUT', p`reviews/${id}/items/${x.n}`, { keep }); }, l.length + (keep ? ' are kept.' : ' are withdrawn when the review closes.'));
  return <>
    <Head title={r.name} up={['Access reviews', 'reviews']} lead={<>{r.open} of {r.items} entries are open. Due <When at={r.due_at} />.</>}>{open && <Button tone="primary" onClick={close}>Close the review</Button>}</Head>
    <progress max={r.items || 1} value={r.items - r.open} aria-label="Decided" />
    <Facts list={[['Started by', <Party of={r.created_by.includes(':') ? r.created_by : 'user:' + r.created_by} />], r.filter.role && ['Only the role', <RoleName of={r.filter.role} link />], r.filter.group && ['Only members of', <Named of={{ type: 'group', id: r.filter.group }} />], !!r.filter.stale_days && ['Only people away for', r.filter.stale_days + ' days'], ['Left undecided', r.filter.drop_unseen ? 'is removed at the end' : 'stays']]} />
    <Pages<ReviewItem> path={p`reviews/${id}/items`} name="Entries" none="Nothing matched." text={x => x.name} bulk={open ? [{ name: 'Keep', run: l => decide(l, true) }, { name: 'Withdraw', danger: true, run: l => decide(l, false) }] : []} cols={[['Who', x => <Named of={x.tuple.subject} />], ['Is', x => x.tuple.relation.startsWith('role.') ? <RoleName of={x.tuple.relation.slice(5)} link /> : plain(x.tuple.relation)], ['Of', x => <Thing of={x.tuple.object} />], ['Last here', x => <When at={x.last_used} />],
      ['', x => <Verdict key={x.n + '' + x.keep} review={id} x={x} open={open} />]]} />
  </>;
}

/** What is found, and what one does about it. */
const kinds: Record<string, [title: string, advice: string]> = {
  unused: ['Unused role', 'Take it away, or let people ask for it when they need it.'], redundant: ['Role that adds nothing', 'Take it away: nothing is lost.'], suspended_with_access: ['Access of a suspended account', 'Take it away if the person will not come back.'], empty_group: ['Role of an empty group', 'Whoever joins the group gets it. Take it away if that is not wanted.'],
  overprivileged: ['More than needed', 'Give a smaller role instead.'], indirect_owner: ['Full control through a group', 'Make sure that everybody in the group should own the organization.'], dormant: ['Away for long', 'Suspend the account, or take its roles away.'], self_service_role: ['Role without an approval', 'Ask for at least one approval in the settings of the role.'],
  escalation_path: ['Way to more access', 'Whoever manages the group can let people in, also themselves.'], separation_of_duties: ['Roles that do not go together', 'Take one of the roles away.'], contradiction: ['Given and blocked', 'Remove one of the two, so that it is clear what is meant.'], incomplete: ['Not everything was looked at', ''],
};
export function Analysis() {
  const remove = (f: Finding) => f.tuple && f.kind !== 'privileged' && canAll('tenant:access.write') && f.tuple.relation.startsWith('role.') && <Row><Link to={['explorer', 'whatif', tuple(f.tuple)]}>What if not?</Link>
    <Button tone="danger" onClick={() => sureThen('Take this role away?', <><Named of={f.tuple!.subject} plain /> lose “<RoleName of={f.tuple!.relation.slice(5)} />” for <Thing of={f.tuple!.object} plain /> at once.</>, 'Take away', () => api('POST', 'assignments/remove', { role: f.tuple!.relation.slice(5), scope: f.tuple!.object, subject: f.tuple!.subject }), 'The role is taken away.')}>Take away</Button></Row>;
  return <>
    <Head title="Analysis" lead="Access that is unused, redundant or in conflict, and ways in which someone could gain more than they have." />
    <Load of={() => get<Paged<Finding>>('analysis')}>{q => <Table name="Findings" rows={q.items} none="Nothing stands out." text={f => (kinds[f.kind]?.[0] ?? f.kind) + ' ' + f.name + ' ' + f.detail} cols={[
      ['Level', f => <State of={f.level} />, f => ({ critical: 0, warning: 1 }[f.level] ?? 2)], ['Found', f => <strong>{kinds[f.kind]?.[0] ?? plain(f.kind)}</strong>, f => f.kind], ['Who', f => <Party of={f.subject} />, f => f.name], ['Why', f => <><Readable text={f.detail} /><p className="small">{kinds[f.kind]?.[1]}</p><Technical of={{ Subject: f.subject, Relationship: f.tuple && tuple(f.tuple) }} /></>], ['', remove]]} />}</Load>
  </>;
}
