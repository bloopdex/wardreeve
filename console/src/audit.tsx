// The audit log: finding events by what happened, who did it and to what.
import { useState } from 'react';
import { api, at, can, download, get, kindWord, me, plain, technical, type Paged } from './lib';
import type { Checkpoint, Kind, Report } from './types';
import { Events } from './account';
import { refOf } from './names';
import { Select, Value, applications, clients, connections, events, groups, hooks, people, roles, type Common, type Source } from './select';
import { Button, Copyable, Fields, Head, Load, Row, ask, attempt, read, type Field } from './ui';

const shortcuts: [string, string][] = [['', 'Everything'], ['login.', 'Sign-ins'], ['user.', 'People'], ['role.', 'Roles'], ['access.', 'Requests'], ['policy.', 'Policies'], ['client.', 'Clients'], ['connection.', 'Providers'], ['key.', 'Keys'], ['tenant.', 'Settings']];
/** What events are about, as far as it can be chosen by name. */
const things: Record<string, [Source, string]> = { user: [people(), 'tenant:users.read'], group: [groups, 'tenant:groups.read'], role: [roles(), 'tenant:read'], application: [applications, 'application:read'], client: [clients(), 'application:read'], connection: [connections, 'tenant:connections.read'], webhook: [hooks, 'tenant:webhooks.write'] };

/** A kind of thing, then one of them: “type:id”. */
function About({ id, name, value }: Common & { value: string }) {
  const r = refOf(value), [kind, set] = useState(r?.type ?? ''), [one, put] = useState(r?.id), source = things[kind];
  return <div className="where"><Value name={name} value={kind && one ? kind + ':' + one : undefined} problem={kind && !one ? 'Choose the ' + kindWord(kind) + ', or anything.' : undefined} />
    <select id={id} value={kind} onChange={ev => { set(ev.target.value); put(undefined); }}><option value="">Anything</option>{Object.entries(things).filter(([, [, may]]) => can(may)).map(([k]) => <option key={k} value={k}>{plain(kindWord(k))}</option>)}{kind && !source && <option value={kind}>{plain(kindWord(kind))}</option>}</select>
    {source && <Select key={kind} id={id + 'o'} name={name + '-of'} label={'Which ' + kindWord(kind)} from={source[0]} value={r?.type === kind ? r.id : undefined} change={put} />}</div>;
}

export function Audit([type = '', actor = '', target = '', since = '', until = '', request = '']: string[]) {
  const dev = technical.use(), who = refOf(actor);
  const query = { type, actor, target, since, until };
  const verify = async () => {
    const both = await attempt(() => Promise.all([api<Report>('POST', 'audit/verify', {}), get<Checkpoint>('audit/checkpoint')]));
    if (!both || both === true) return;
    const [r, c] = both;
    await ask({ title: r.ok ? 'The log is whole' : 'The log was changed', submit: 'Close', body: <><p className={r.ok ? 'notice' : 'error'}>{r.ok ? r.events + ' events under ' + r.seals + ' seals were checked.' : r.problem}</p>
      <p>Keep this checkpoint outside of Wardreeve. Checked against it, not even an administrator of the database can shorten the log unnoticed.</p><Copyable text={JSON.stringify(c, null, 2)} label="Checkpoint" /></> });
  };
  const list = (all: Kind[]): (Field | false)[] => [{ name: 'type', label: 'What happened', type: 'pick', from: events, value: all.some(k => k.type === type) ? type : undefined, placeholder: shortcuts.find(([k]) => k && k === type)?.[1] ?? 'Anything' },
    { name: 'actor', label: 'Who did it', type: 'pick', from: people(), value: who?.type === 'user' ? who.id : undefined, placeholder: 'Anybody' }, { name: 'target', label: 'To what', type: 'own', view: (c: Common) => <About {...c} value={target} /> },
    { name: 'since', label: 'From', type: 'when', value: since }, { name: 'until', label: 'Until', type: 'when', value: until }, (dev || !!request) && { name: 'request', label: 'Request', value: request, help: 'The X-Request-Id of an answer: everything that this one request did.' }];
  const go = (v: Record<string, any>) => { location.hash = at('audit', ...[v.type ?? (shortcuts.some(([k]) => k === type) ? type : ''), v.actor ? 'user:' + v.actor : '', v.target ?? '', v.since ?? '', v.until ?? '', v.request ?? '']).replace(/\/+$/, ''); };
  return <>
    <Head title="Audit log" lead="Everything that was done, by whom and to what. Events are sealed one after another, so that nobody can change or remove one unnoticed; there is no way to edit them here.">
      <Button onClick={verify}>Verify</Button><Button onClick={() => attempt(() => download('audit/export', me().tenant.slug + '-audit.jsonl', query), 'The events were saved.')}>Export</Button></Head>
    <Row>{shortcuts.map(([k, name]) => <a key={k} className="button small-button" aria-current={type === k ? 'true' : undefined} href={at('audit', k)}>{name}</a>)}</Row>
    <Load of={() => get<Paged<Kind>>('events')}>{all => { const l = list(all.items); return <form key={[type, actor, target, since, until, request].join()} className="panel" onSubmit={ev => { ev.preventDefault(); const root = ev.currentTarget; attempt(async () => go(await read(root, l))); }}><div className="cols"><Fields list={l} /></div><Row><button className="primary">Search</button>{(type || actor || target || since || until || request) && <a className="button" href={at('audit')}>Start over</a>}</Row></form>; }}</Load>
    <Events path="audit" query={{ ...query, request }} none="No event matches." />
  </>;
}
