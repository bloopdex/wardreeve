// Who holds which role, requests, reviews, and what stands out.
import { useState } from 'react';
import { relationWord, word, api, at, can, canAll, get, go, me, p, plain, refresh, tuple, useData, type Paged } from './lib';
import type { AssignmentRow, Finding, Request, Review, ReviewItem } from './types';
import { Decide, Requests, Source } from './account';
import { Scope, Named, Party, Readable, RoleName, Thing } from './names';
import { together } from './places';
import { Select, Where, groups, roles, subjects, type Common } from './select';
import { Button, Day, Empty, Facts, Head, Lead, Link, Load, Pages, Row, Segments, State, Table, Tag, Technical, Wait, When, act, ask, askThen, attempt, sure, sureThen, toast } from './ui';
import { tr, trn } from './i18n.ts';
import { each } from './pure.ts';

/** Who holds which role, all of them or those of one person, group or role. */
export function Assignments([by, id = '']: string[]) {
  const query = by === 'role' ? { role: id } : by === 'user' || by === 'group' ? { subject_type: by, subject_id: id } : {}, write = can('tenant:access.write');
  const one = by === 'user' || by === 'group' ? { id, type: by, name: '', value: by === 'user' ? { type: by, id } : { type: by, id, relation: 'member' } } : undefined;
  const assign = () => askThen({
    title: tr`Assign a role`, submit: tr`Assign`, done: tr`The role is assigned.`, form: [
      { name: 'who', label: tr`People and groups`, type: 'pick', from: subjects, many: true, required: true, value: one && [one], help: tr`Every member of a group has its roles.` },
      { name: 'role', label: tr`Role`, type: 'pick', from: roles(), required: true, value: by === 'role' ? id : undefined },
      { name: 'where', label: tr`Applies to`, type: 'own', view: (c: Common) => <Where {...c} />, help: tr`It also applies to everything inside.` }, { name: 'expires_at', label: tr`Ends on (optional)`, type: 'when' }],
    run: async v => { for (const subject of v.who) await api('POST', 'assignments', { role: v.role, scope: v.where, subject, expires_at: v.expires_at }); return true; },
  });
  const away = (l: AssignmentRow[]) => sureThen(l.length === 1 ? tr`Remove this assignment?` : trn(l.length, 'Remove # assignment?', 'Remove # assignments?'), l.length === 1 ? <>{tr`${<Named of={l[0]!.subject} plain />} will lose “${<RoleName of={l[0]!.role} />}” for ${<Thing of={l[0]!.scope} plain />} at once.`}</> : tr`The people and groups lose these roles at once.`, tr`Remove`,
    each(l, a => api('POST', 'assignments/remove', { role: a.role, scope: a.scope, subject: a.subject })), l.length === 1 ? tr`The assignment was removed.` : trn(l.length, '# assignment was removed.', '# assignments were removed.'));
  const button = write && <Button tone="primary" icon="plus" onClick={assign}>{tr`Assign role`}</Button>;
  return <>
    <Head title={together('assignments') ? tr`Roles` : tr`Role assignments`} name={tr`Role assignments`} lead={tr`Who holds which role, what it applies to, and until when.`} tabs={together('assignments')}>{button}</Head>
    <div className="toolbar"><div className="filter"><label className="sr" htmlFor="only-role">{tr`Role`}</label><Select key={'r' + by + id} id="only-role" name="" from={roles()} placeholder={tr`Any role`} value={by === 'role' ? id : undefined} change={v => v ? go('assignments', 'role', v) : by === 'role' && go('assignments')} /></div>
      <div className="filter"><label className="sr" htmlFor="only-who">{tr`Person or group`}</label><Select key={'w' + by + id} id="only-who" name="" from={{ ...subjects, type: by === 'group' ? 'group' : 'user' }} placeholder={tr`Any person or group`} value={one} change={v => v ? go('assignments', v.type, v.id) : one && go('assignments')} /></div></div>
    <Pages<AssignmentRow> path="assignments" query={query} name={tr`Assignments`} none={<Empty icon="roles" title={by ? tr`No assignments match` : tr`No role is assigned yet`} action={button}>{tr`Assign a role to a person or a group, for the whole organization or for one thing in it.`}</Empty>} called={a => tr`${word(a.role)} of ${a.name}`} bulk={[write && { name: tr`Remove`, danger: true, run: away }]}
      menu={a => [can('application:decisions.explain') && { name: tr`Preview removing it`, icon: 'explorer', to: at('explorer', 'whatif', tuple({ object: a.scope, relation: 'role.' + a.role, subject: a.subject })) }, write && { name: tr`Remove assignment`, icon: 'trash', danger: true, run: () => away([a]) }]} cols={[
        [tr`Person or group`, a => <span className="name"><Named of={a.subject} /></span>], [tr`Role`, a => <RoleName of={a.role} link />], [tr`Applies to`, a => <Scope of={a.scope} />], [tr`Expires`, a => <When at={a.expires_at} />], [tr`Source`, a => <Source of={a.source} />]]} />
  </>;
}

const empties: Record<string, [string, string]> = { pending: [tr`No requests are waiting`, tr`Requests appear here when people ask for a role or a single operation that needs approval.`], unchecked: [tr`No emergencies to review`, tr`When someone uses emergency access, somebody else has to confirm afterwards that it was right.`], approved: [tr`No approved requests`, tr`Access that was approved and has not ended appears here.`] };
export function RequestsPage([state = 'pending']: string[]) {
  const look = (r: Request) => askThen({
    title: tr`Review emergency access`, text: tr`Record what the access was used for and whether that was right.`, submit: tr`Complete review`, form: [{ name: 'comment', label: tr`Result`, type: 'textarea', required: true }], run: v => api('POST', p`requests/${r.id}/review`, v), done: tr`The review is recorded.`,
  });
  const [title, note] = empties[state] ?? [tr`No requests yet`, ''];
  return <>
    <Head title={together('requests') ? tr`Governance` : tr`Access requests`} name={tr`Access requests`} lead={tr`Temporary access that people have asked for, and emergencies that need a second look.`} tabs={together('requests')} />
    <div className="toolbar"><Segments label={tr`Status`} now={state} list={[['pending', tr`Waiting`, at('requests', 'pending')], ['approved', tr`Approved`, at('requests', 'approved')], ['unchecked', tr`Emergencies to review`, at('requests', 'unchecked')], ['all', tr`All`, at('requests', 'all')]]} /></div>
    <Pages<Request> path="requests" query={state === 'unchecked' ? { unchecked: true, limit: 50 } : { state: state === 'all' ? '' : state, limit: 50 }} name={tr`Requests`} none={<Empty icon="governance" title={title}>{note}</Empty>} list={rows =>
      <Requests list={rows} none={<Empty icon="governance" title={title}>{note}</Empty>} actions={r => <>
        <Decide on={r} />
        {r.state === 'approved' && <Button tone="danger" onClick={() => act(() => api('POST', p`requests/${r.id}/end`), tr`The access has ended.`)}>{tr`End access`}</Button>}
        {r.kind === 'emergency' && !r.reviewed_at && r.requester_id !== me().user.id && <Button tone="primary" onClick={() => look(r)}>{tr`Review`}</Button>}</>} />} />
  </>;
}

const Progress = ({ of: r }: { of: Review }) => <span className="progress"><progress max={r.items || 1} value={r.items - r.open} aria-label={tr`Decided in ${r.name}`} /><span>{tr`${r.items - r.open} of ${r.items}`}</span></span>;
export function Reviews([id]: string[]) {
  if (id) return <OneReview id={id} />;
  const start = async () => {
    const r = await ask<Review>({
      title: tr`Start an access review`, text: tr`Lists everybody’s access as it is now. Whatever you revoke is removed when the review is closed.`, submit: tr`Start review`, form: [
        { name: 'name', label: tr`Name`, required: true, value: tr`Review ${new Date().toISOString().slice(0, 7)}` }, { name: 'due_at', label: tr`Due`, type: 'when', required: true, value: new Date(Date.now() + 14 * 864e5) },
        { name: 'role', label: tr`Only this role (optional)`, type: 'pick', from: roles() }, { name: 'group', label: tr`Only members of this group (optional)`, type: 'pick', from: groups },
        { name: 'stale_days', label: tr`Only people who have been away for`, unit: tr`days`, type: 'number', value: 0, help: tr`0 includes everybody.` }, { name: 'drop_unseen', label: tr`Also remove what is undecided when it closes`, type: 'check' }],
      run: v => api('POST', 'reviews', { name: v.name, due_at: v.due_at, filter: { role: v.role, group: v.group, stale_days: v.stale_days, drop_unseen: v.drop_unseen } }),
    });
    if (r) go('reviews', r.id);
  };
  const button = can('tenant:reviews.write') && <Button tone="primary" icon="plus" onClick={start}>{tr`Start review`}</Button>;
  return <>
    <Head title={together('reviews') ? tr`Governance` : tr`Access reviews`} name={tr`Access reviews`} lead={tr`Go through who has what, keep what is needed, and revoke the rest.`} tabs={together('reviews')}>{button}</Head>
    <Pages<Review> path="reviews" query={{ limit: 50 }} name={tr`Reviews`} none={<Empty icon="governance" title={tr`No access reviews yet`} action={button}>{tr`A regular review finds access that people no longer need. Many standards ask for one every quarter.`}</Empty>} cols={[[tr`Review`, r => <span className="name"><Link to={['reviews', r.id]}>{r.name}</Link></span>], [tr`Decided`, r => <Progress of={r} />], [tr`Due`, r => <When at={r.due_at} />],
      [tr`Status`, r => r.closed_at ? <Tag>{tr`Closed`}</Tag> : new Date(r.due_at) < new Date() ? <Tag tone="bad">{tr`Overdue`}</Tag> : <Tag tone="warn">{tr`Still open`}</Tag>]]} />
  </>;
}

function Verdict({ x, keep, open, say }: { x: ReviewItem; keep: boolean | null; open: boolean; say: (keep: boolean) => unknown }) {
  return <Row>{keep === null ? !open && <Tag tone="warn">{tr`Undecided`}</Tag> : keep ? <Tag tone="good">{tr`Kept`}</Tag> : <Tag tone="bad">{tr`Revoked`}</Tag>}{x.decided_by && x.decided_at && keep === x.keep && <span className="small"><Party of={x.decided_by} />, <When at={x.decided_at} /></span>}
    {open && <><Button disabled={keep === true} onClick={() => say(true)}>{tr`Keep`}</Button><Button tone="danger" disabled={keep === false} onClick={() => say(false)}>{tr`Revoke`}</Button></>}</Row>;
}

function OneReview({ id }: { id: string }) {
  const q = useData(() => get<Review>(p`reviews/${id}`), id);
  // What was decided here since the page was loaded: loading it again for each would fold up a long list.
  const [since, note] = useState<{ on?: Review; keep: Record<number, boolean>; more: number }>({ keep: {}, more: 0 }), now = since.on === q.data ? since : { on: q.data, keep: {} as Record<number, boolean>, more: 0 };
  if (!q.data) return <><Head title={tr`Review`} up={[tr`Access reviews`, 'reviews']} /><Wait on={q} /></>;
  const r = q.data, open = !r.closed_at && can('tenant:reviews.write');
  const close = async () => {
    const v = await sure(tr`Close the review?`, r.filter.drop_unseen ? tr`What was revoked is removed now, and so is what is still undecided.` : tr`What was revoked is removed now. What is still undecided stays.`, tr`Close review`, () => api('POST', p`reviews/${id}/close`));
    if (v) { toast(trn(v.removed, '# entry was removed.', '# entries were removed.')); refresh(); }
  };
  const put = (x: ReviewItem, keep: boolean) => api('PUT', p`reviews/${id}/items/${x.n}`, { keep });
  const say = (x: ReviewItem, keep: boolean) => attempt(async () => { await put(x, keep); note(old => { const was = old.on === r ? old : now; return { on: r, keep: { ...was.keep, [x.n]: keep }, more: was.more + ((x.keep ?? was.keep[x.n]) === undefined ? 1 : 0) }; }); });
  const decide = (l: ReviewItem[], keep: boolean) => act(async () => { for (const x of l) await put(x, keep); }, keep ? trn(l.length, '# entry will be kept.', '# entries will be kept.') : trn(l.length, '# entry will be removed when the review closes.', '# entries will be removed when the review closes.'));
  return <>
    <Head title={r.name} state={r.closed_at ? <Tag>{tr`Closed`}</Tag> : <Tag tone="warn">{tr`Still open`}</Tag>} up={[tr`Access reviews`, 'reviews']} lead={<>{tr`Due ${<When at={r.due_at} />}`}</>}>{open && <Button tone="primary" onClick={close}>{tr`Close review`}</Button>}</Head>
    <Facts list={[[tr`Decided`, <Progress of={{ ...r, open: r.open - now.more }} />], [tr`Started by`, <Party of={r.created_by.includes(':') ? r.created_by : 'user:' + r.created_by} />], r.filter.role && [tr`Only the role`, <RoleName of={r.filter.role} link />], r.filter.group && [tr`Only members of`, <Named of={{ type: 'group', id: r.filter.group }} />], !!r.filter.stale_days && [tr`Only people away for`, tr`${r.filter.stale_days} days`], [tr`Undecided entries`, r.filter.drop_unseen ? tr`Are removed at the end` : tr`Stay as they are`]]} />
    <h2>{tr`Entries`}</h2>
    <Pages<ReviewItem> path={p`reviews/${id}/items`} name={tr`Entries`} none={tr`Nothing matched the review’s filters.`} text={x => x.name} bulk={open ? [{ name: tr`Keep`, run: l => decide(l, true) }, { name: tr`Revoke`, danger: true, run: l => decide(l, false) }] : []} cols={[[tr`Person or group`, x => <span className="name"><Named of={x.tuple.subject} /></span>], [tr`Access`, x => <Lead note={<Thing of={x.tuple.object} />}>{x.tuple.relation.startsWith('role.') ? <RoleName of={x.tuple.relation.slice(5)} link /> : relationWord(x.tuple.relation)}</Lead>], [tr`Last active`, x => <Day at={x.last_used} />],
      ['', x => <Verdict x={x} keep={now.keep[x.n] ?? x.keep ?? null} open={open} say={keep => say(x, keep)} />]]} />
  </>;
}

/** What is found, and what one does about it. */
const kinds: Record<string, [title: string, advice: string]> = {
  unused: [tr`Unused role`, tr`Remove it, or let people request it when they need it.`], redundant: [tr`Role that adds nothing`, tr`Remove it: nothing is lost.`], suspended_with_access: [tr`Access of a suspended account`, tr`Remove it if the person will not come back.`], empty_group: [tr`Role of an empty group`, tr`Whoever joins the group gets it. Remove it if that is not wanted.`],
  overprivileged: [tr`More than needed`, tr`Assign a smaller role instead.`], indirect_owner: [tr`Full control through a group`, tr`Make sure that everybody in the group should own the organization.`], dormant: [tr`Inactive account`, tr`Suspend the account, or remove its roles.`], self_service_role: [tr`Role without approval`, tr`Require at least one approval in the settings of the role.`],
  escalation_path: [tr`Way to more access`, tr`Whoever manages the group can let people in, including themselves.`], separation_of_duties: [tr`Conflicting roles`, tr`Remove one of the roles.`], contradiction: [tr`Given and blocked`, tr`Remove one of the two, so that it is clear what is meant.`], incomplete: [tr`Not everything was examined`, ''], outdated_relationships: [tr`Relationships from an older model`, tr`Remove them if you will not go back to the version before.`], unused_client: [tr`Client that nobody uses`, tr`Switch it off, and delete it if nobody misses it.`], old_secret: [tr`Old secret`, tr`Make a new one, or let the program sign in without a secret.`], waiting_permission: [tr`Permission for something that is not there`, tr`Remove it from the role, unless the application is still to come.`],
};
export function Analysis() {
  const menu = (f: Finding) => f.tuple && f.kind !== 'privileged' && canAll('tenant:access.write') && f.tuple.relation.startsWith('role.') ? [{ name: tr`Preview removing it`, icon: 'explorer' as const, to: at('explorer', 'whatif', tuple(f.tuple)) },
    { name: tr`Remove assignment`, icon: 'trash' as const, danger: true, run: () => sureThen(tr`Remove this assignment?`, <>{tr`${<Named of={f.tuple!.subject} plain />} will lose “${<RoleName of={f.tuple!.relation.slice(5)} />}” for ${<Thing of={f.tuple!.object} plain />} at once.`}</>, tr`Remove`, () => api('POST', 'assignments/remove', { role: f.tuple!.relation.slice(5), scope: f.tuple!.object, subject: f.tuple!.subject }), tr`The assignment was removed.`) }] : [];
  return <>
    <Head title={together('analysis') ? tr`Governance` : tr`Access insights`} name={tr`Access insights`} lead={tr`Access that is unused, redundant or conflicting, and ways in which someone could gain more than they have.`} tabs={together('analysis')} />
    <Load of={() => get<Paged<Finding>>('analysis')}>{q => <Table name={tr`Findings`} rows={q.items} none={<Empty icon="ok" title={tr`Nothing stands out`}>{tr`No unused, redundant or conflicting access was found.`}</Empty>} text={f => (kinds[f.kind]?.[0] ?? f.kind) + ' ' + f.name + ' ' + f.detail} called={f => (kinds[f.kind]?.[0] ?? plain(f.kind)) + ', ' + f.name} menu={menu} cols={[
      [tr`Severity`, f => <State of={f.level} />, f => ({ critical: 0, high: 0, warning: 1 }[f.level] ?? 2)], [tr`Finding`, f => <Lead note={kinds[f.kind]?.[1]}>{kinds[f.kind]?.[0] ?? plain(f.kind)}</Lead>, f => f.kind], [tr`Concerns`, f => <Party of={f.subject} />, f => f.name], [tr`Reason`, f => <><Readable text={f.detail.replace(/\b[a-z]+(_[a-z]+)+\b/g, r => '“' + word(r) + '”')} /><Technical of={{ Subject: f.subject, Relationship: f.tuple && tuple(f.tuple) }} /></>]]} />}</Load>
  </>;
}
