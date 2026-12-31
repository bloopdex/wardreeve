// The audit log: finding events by what happened, who did it and to what.
import { useMemo, useState } from 'react';
import { capital, api, at, can, download, get, kindWord, me, technical, type Paged } from './lib';
import type { Checkpoint, Kind, Report } from './types';
import { Events } from './events';
import { Icon } from './icons';
import { Party, Thing, refOf } from './names';
import { Select, Value, applications, clients, connections, events, groups, hooks, people, roles, type Common, type Source } from './select';
import { Button, Copyable, Empty, Fields, Head, Load, Row, Segments, ask, attempt, read, type Field, When } from './ui';
import type { ReactNode } from 'react';
import { locale, tr, trn } from './i18n.ts';

const areas: [string, string][] = [['', tr`All events`], ['login.', tr`Sign-ins`], ['user.', tr`Users`], ['group.', tr`Groups`], ['role.', tr`Roles`], ['access.', tr`Access requests`], ['policy.', tr`Policies`], ['client.', tr`Clients`], ['connection.', tr`Identity providers`], ['webhook.', tr`Webhooks`], ['key.', tr`Signing keys`], ['tenant.', tr`Settings`]];
/** Times that go along with the clock; they stand in the address like this, so that a link stays true. */
const spans: Record<string, [string, number]> = { '24h': [tr`24 hours`, 1], '7d': [tr`7 days`, 7], '30d': [tr`30 days`, 30] };
/** What events are about, as far as it can be chosen by name. */
const things: Record<string, [Source, string]> = { user: [people(), 'tenant:users.read'], group: [groups, 'tenant:groups.read'], role: [roles(), 'tenant:read'], application: [applications, 'application:read'], client: [clients(), 'application:read'], connection: [connections, 'tenant:connections.read'], webhook: [hooks, 'tenant:webhooks.write'] };

/** A kind of thing, then one of them: “type:id”. */
function About({ id, name, value }: Common & { value: string }) {
  const r = refOf(value), [kind, set] = useState(r?.type ?? ''), [one, put] = useState(r?.id), source = things[kind];
  return <div className="where"><Value name={name} value={kind && one ? kind + ':' + one : undefined} problem={kind && !one ? tr`Choose the ${kindWord(kind)}, or “Anything”.` : undefined} />
    <select id={id} value={kind} onChange={ev => { set(ev.target.value); put(undefined); }}><option value="">{tr`Anything`}</option>{Object.entries(things).filter(([, [, may]]) => can(may)).map(([k]) => <option key={k} value={k}>{capital(kindWord(k))}</option>)}{kind && !source && <option value={kind}>{capital(kindWord(kind))}</option>}</select>
    {source && <Select key={kind} id={id + 'o'} name={name + '-of'} label={tr`Which ${kindWord(kind)}`} from={source[0]} value={r?.type === kind ? r.id : undefined} change={put} />}</div>;
}
async function verify() {
  const both = await attempt(() => Promise.all([api<Report>('POST', 'audit/verify', {}), get<Checkpoint>('audit/checkpoint')]));
  if (!both || both === true) return;
  const [r, c] = both;
  await ask({ title: tr`Integrity of the log`, submit: tr`Close`, body: <><div className={'verdict ' + (r.ok ? 'allow' : 'deny')}><Icon name={r.ok ? 'ok' : 'alert'} /><div><strong>{r.ok ? tr`The log is intact` : tr`The log was changed`}</strong><p>{r.ok ? tr`${trn(r.events, '# event', '# events')} under ${trn(r.seals, '# seal', '# seals')} were checked.` : r.problem}{r.ok && r.begins && <> {tr`It begins on ${<When at={r.begins} />}. Your settings have removed what was older.`}</>}</p></div></div>
    <p>{tr`Keep this checkpoint outside of Wardreeve. Checked against it, not even an administrator of the database can shorten the log unnoticed.`}</p><Copyable text={JSON.stringify(c, null, 2)} label={tr`Checkpoint`} title={tr`Checkpoint`} /></> });
}

export function Audit([type = '', actor = '', target = '', since = '', until = '', request = '']: string[]) {
  const dev = technical.use(), who = refOf(actor), from = useMemo(() => spans[since] ? new Date(Date.now() - spans[since][1] * 864e5).toISOString() : since, [since]);
  const now = [type, actor, target, since, until, request], query = { type, actor, target, since: from, until };
  const to = (change: Record<number, string>) => at('audit', ...now.map((x, i) => change[i] ?? x)).replace(/\/+$/, '');
  const [open, show] = useState(!!(actor || target || until || request || since && !spans[since]));
  const time = (s: string) => new Date(s).toLocaleString(locale, { dateStyle: 'medium', timeStyle: 'short' });
  const list = (all: Kind[]): (Field | false)[] => [{ name: 'type', label: tr`Event`, type: 'pick', from: events, value: all.some(k => k.type === type) ? type : undefined, placeholder: areas.find(([k]) => k && k === type)?.[1] ?? tr`Any event` },
    { name: 'actor', label: tr`Performed by`, type: 'pick', from: people(), value: who?.type === 'user' ? who.id : undefined, placeholder: tr`Anybody` }, { name: 'target', label: tr`Affected`, type: 'own', view: (c: Common) => <About {...c} value={target} /> },
    { name: 'since', label: tr`From`, type: 'when', value: spans[since] ? '' : since }, { name: 'until', label: tr`Until`, type: 'when', value: until }, (dev || !!request) && { name: 'request', label: tr`Request ID`, value: request, help: tr`The X-Request-Id of a response: everything that this one request did.` }];
  const go = (v: Record<string, any>) => { location.hash = to({ 0: v.type || (areas.some(([k]) => k === type) ? type : ''), 1: v.actor ? 'user:' + v.actor : '', 2: v.target ?? '', 3: v.since || (spans[since] ? since : ''), 4: v.until ?? '', 5: v.request ?? '' }); };
  const on = target && refOf(target), chips: [string, ReactNode, number][] = ([
    [type && !areas.some(([k]) => k === type), tr`Event`, <Load of={() => get<Paged<Kind>>('events')}>{all => <>{all.items.find(k => k.type === type)?.name ?? type}</>}</Load>, 0], [actor, tr`Performed by`, <Party of={actor} />, 1], [target, tr`Affected`, on ? <Thing of={on} plain /> : target, 2],
    [since && !spans[since], tr`From`, since && !spans[since] && time(since), 3], [until, tr`Until`, until && time(until), 4], [request, tr`Request`, <code>{request.slice(0, 8)}…</code>, 5]] as [any, string, ReactNode, number][]).filter(x => x[0]).map(([, a, b, c]) => [a, b, c]);
  return <>
    <Head title={tr`Audit log`} lead={tr`Everything that was done, by whom and to what. Events are sealed one after another, so that nobody can change or remove one unnoticed.`}>
      <Button icon="authentication" onClick={verify}>{tr`Verify integrity`}</Button><Button icon="download" onClick={() => attempt(() => download('audit/export', me().tenant.slug + '-audit.jsonl', query), tr`The events were saved.`)}>{tr`Export`}</Button></Head>
    <div className="toolbar"><select aria-label={tr`Category`} value={areas.some(([k]) => k === type) ? type : ''} onChange={ev => { location.hash = to({ 0: ev.target.value }); }}>{areas.map(([k, name]) => <option key={k} value={k}>{name}</option>)}</select>
      <Segments label={tr`Time`} now={since || until ? since : ''} list={[['', tr`Any time`, to({ 3: '', 4: '' })], ...Object.entries(spans).map(([k, [name]]) => [k, name, to({ 3: k, 4: '' })] as [string, string, string])]} />
      <Button icon="search" aria-expanded={open} onClick={() => show(!open)}>{tr`More filters`}</Button></div>
    {open && <Load of={() => get<Paged<Kind>>('events')}>{all => { const l = list(all.items); return <form key={now.join()} className="ask filters" onSubmit={ev => { ev.preventDefault(); const root = ev.currentTarget; attempt(async () => go(await read(root, l))); }}><div className="cols"><Fields list={l} /></div><Row><button className="primary">{tr`Apply filters`}</button></Row></form>; }}</Load>}
    {chips.length > 0 && <ul className="chips" aria-label={tr`Filters in use`}>{chips.map(([name, what, i]) => <li key={i}><span className="small">{name}</span> {what}<a className="button quiet" href={to({ [i]: '' })} aria-label={tr`Remove filter ${name}`}><Icon name="no" /></a></li>)}<li className="bare"><a href={at('audit')}>{tr`Clear all`}</a></li></ul>}
    <Events path="audit" query={{ ...query, request }} none={now.some(Boolean) ? <Empty icon="search" title={tr`No event matches`} action={<a className="button" href={at('audit')}>{tr`Clear filters`}</a>}>{tr`Try a longer time or fewer filters.`}</Empty> : undefined} />
  </>;
}
