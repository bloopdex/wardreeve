// The explorer: who can, why, what else, what if, and the relationships around something.
import { useRef, useState, type ReactNode } from 'react';
import { api, at, canAll, chain, get, go, kinds, node, p, readTuple, tuple, useData, words, wrong, type Paged } from './lib';
import type { App, AuthzDecision, Edge, Graph, Model, ObjectList, Path, Simulation, SubjectList, Version } from './types';
import { Button, Empty, Facts, Form, Head, Json, Link, Load, More, Panel, State, Table, Tabs, Tag, Tags, Wait, When, ask, type Field } from './ui';
import { Icon } from './icons';

export type Names = Record<string, string>;
const reasons: Record<string, string> = {
  granted: 'A role, a relationship or a policy allows it.', step_up_required: 'A stronger sign-in is needed.', reauthentication_required: 'A fresh sign-in is needed.', approval_required: 'Someone has to approve this first.', no_match: 'Nothing allows it.',
  forbidden: 'A policy forbids it.', no_active_policy: 'The application has published no policies yet.', policy_error: 'A policy could not be evaluated, and that is never a yes.', invalid_input: 'The question does not fit the model.', stale: 'The data is older than the caller demands.',
};
const links: Record<string, string> = { user: 'users', group: 'groups' };

/** From a person to an object, each step by the relation that leads there. */
export function Chain({ of, names }: { of: Path; names?: Names }) {
  return <ol className="chain">{chain(of).map((s, i) => {
    const [type, id] = [s.node.slice(0, s.node.indexOf(':')), s.node.slice(s.node.indexOf(':') + 1)], name = names?.[id] ?? names?.[s.node] ?? (type === 'tenant' ? 'everything' : id);
    return <li key={i}>{s.by && <span className="by">{words(s.by)}<Icon name="arrow" /></span>}<span className="stop"><small>{type}</small>{links[type] && names && id !== '*' ? <Link to={[links[type], id]}>{name}</Link> : <b>{name}</b>}</span></li>;
  })}</ol>;
}

/** The attributes that policies read, with the values they found. */
function Read({ d }: { d: AuthzDecision }) {
  const x = d.explanation!, from: Record<string, any> = { principal: { ...x.principal?.attributes, kind: x.principal?.kind, username: x.principal?.username }, context: { sys: x.context } };
  const list = [...new Set(x.policies?.flatMap(q => q.reads ?? []))].map(k => [k, k.split('.').reduce<any>((o, s) => o?.[s], from)] as const);
  if (!list.length) return null;
  return <><h3>What these policies looked at</h3><Facts list={list.map(([k, v]) => [k, v === undefined ? <span className="small">{k.startsWith('resource') ? 'as sent with the question' : 'not set'}</span> : <code>{JSON.stringify(v)}</code>])} /></>;
}

export function Decision({ d, object, names }: { d: AuthzDecision; object?: string; names?: Names }) {
  const x = d.explanation, obligations = (l?: { kind: string; args?: string[] }[]) => l?.length ? <Tags of={l.map(o => [o.kind, ...(o.args ?? [])].join(' '))} /> : null;
  const part = (title: string, list: Path[] | undefined, bad?: boolean) => list && list.length > 0 && <><h3>{title}</h3><ul className="paths">{list.map((r, i) => <li key={i} className={r.granting ? 'granting' : undefined}>
    <Chain of={r} names={names} />
    <p>{r.granting && <Tag tone={bad ? 'bad' : 'good'}>{bad ? 'this refuses it' : d.allowed ? 'this allows it' : 'this alone would allow it'}</Tag>}{object && kinds(r, object).map(k => <Tag key={k} tone={k === 'temporary' ? 'warn' : undefined}>{k}</Tag>)}{r.until && <span className="small">until <When at={r.until} /></span>}
      {!bad && object && canAll('tenant:access.read') && <Link to={['explorer', 'whatif', r.via.at(-1)!]}>What if it went away?</Link>}</p></li>)}</ul></>;
  return <div className="decision">
    <p className={'verdict ' + d.result}><Icon name={d.result === 'allow' ? 'ok' : d.result === 'deny' ? 'no' : 'alert'} /><strong>{d.result}</strong> <span>{reasons[d.reason] ?? words(d.reason)}{d.message && ': ' + d.message}</span></p>
    {x?.detail && x.detail !== d.reason && <p>{x.detail}</p>}
    <Facts list={[obligations(d.obligations) && ['Obligations', obligations(d.obligations)], obligations(d.required) && ['Would be allowed with', obligations(d.required)], x?.would_grant && x.would_grant.length > 0 && ['Relations that would allow it', <Tags of={x.would_grant} />], d.policy_version && ['Policy version', d.policy_version],
      x?.delegation && x.delegation.length > 0 && ['Delegated', <Tags of={x.delegation} />]]} />
    {x && <>
      {part('Relationships', x.relations)}{part('Roles', x.roles)}{part('Refusals', x.denials, true)}
      {x.policies && x.policies.length > 0 && <><h3>Policies that decided</h3>{x.policies.map(q => q.id.startsWith('sys.') ? <p key={q.id}><Tag tone={q.effect === 'permit' ? 'good' : 'bad'}>{q.effect}</Tag> built in: {q.effect === 'permit' ? 'roles and relationships above give it' : 'a refusal above takes it away'}</p>
        : <More key={q.id} label={q.effect + ' ' + q.id}>{q.description && <p>{q.description}</p>}<pre tabIndex={0}>{q.text}</pre></More>)}<Read d={d} /></>}
      {x.errors && <><h3>Policies that failed</h3><Json of={x.errors} /></>}
      {x.context && <More label="Everything the policies could see"><Json of={{ principal: x.principal, 'context.sys': x.context }} /></More>}</>}
  </div>;
}

/** The types and actions of all applications' active models. */
export async function vocabulary() {
  const out: Record<string, string[]> = {};
  await Promise.all((await get<Paged<App>>('applications')).items.map(async a => {
    if (!a.active_version) return;
    try {
      const v = await get<Version & { model: Model }>(p`applications/${a.id}/versions/${a.active_version}`);
      for (const [t, x] of Object.entries(v.model.types ?? {})) out[a.slug + '.' + t] = Object.keys(x.actions ?? {});
    } catch { /* not visible to this person */ }
  }));
  return out;
}
/** Names of what lies around somebody, for those who may see relationships. */
export const namesAround = async (id?: string): Promise<Names> => id && canAll('tenant:access.read') ? (await get<Graph>('graph', { type: 'user', id, up: true }).catch(() => null))?.names ?? {} : {};

const example = '{"class": "secret"}';

/** Fields for a question, of which the actions follow the type. */
function useQuestion(all: Record<string, string[]>, want: { principal?: 'required' | 'optional'; id?: boolean }) {
  const types = Object.keys(all).sort(), [type, set] = useState(types[0]!);
  const list: (Field | false)[] = [
    !!want.principal && { name: 'principal', label: want.principal === 'optional' ? 'Who (optional)' : 'Who', type: 'user', required: want.principal === 'required', placeholder: 'Username or email' },
    { name: 'type', label: 'Type of object', type: 'select', options: types, change: set }, !!want.id && { name: 'id', label: 'ID of the object', required: true },
    { name: 'action', label: 'Wants to', type: 'select', options: all[type] ?? [] },
    { name: 'attributes', label: 'Attributes of the object (optional)', type: 'json', rows: 2, placeholder: example }, { name: 'context', label: 'Context (optional)', type: 'json', rows: 2 }];
  return list;
}

type Part = 'check' | 'who' | 'what' | 'whatif' | 'graph';
export function Explorer([part = 'check', ...rest]: string[]) {
  const q = useData(vocabulary);
  const names: [string, Part][] = [['Why?', 'check'], ['Who can?', 'who'], ['What can they do?', 'what'], ['What if?', 'whatif'], ['Graph', 'graph']];
  let content: ReactNode;
  if (part === 'graph') content = <GraphPage type={rest[0]} id={rest[1]} />;
  else if (!q.data) content = <Wait on={q} />;
  else if (!Object.keys(q.data).length) content = <Empty action={<Link to={['apps']}>To the applications</Link>}>No application has an active model yet, so there is nothing to ask about.</Empty>;
  else if (part === 'whatif') content = <WhatIf words={q.data} remove={rest[0]} />;
  else content = <Question key={part} part={part} words={q.data} />;
  return <><Head title="Access explorer" lead="Answers come from the same engine that answers your applications, with the relationships and policies of this moment. Questions asked here are not logged as decisions." />
    <Tabs now={part} list={names.map(([t, k]) => [t, 'explorer', k])} />{content}</>;
}

function Question({ part, words: all }: { part: string; words: Record<string, string[]> }) {
  const [out, show] = useState<ReactNode>(null);
  const list = useQuestion(all, { principal: part === 'who' ? undefined : 'required', id: part !== 'what' });
  return <div className="asking"><Panel><Form list={list} submit="Ask" run={async v => {
    const resource = { type: v.type, id: v.id ?? '', attributes: v.attributes }, context = v.context, object = v.type + ':' + v.id;
    if (part === 'check') {
      const [r, names] = await Promise.all([api<Simulation>('POST', 'simulate', { requests: [{ principal: v.principal, action: v.action, resource, context }] }), namesAround(v.principal)]);
      show(<Decision d={r.before[0]!} object={object} names={names} />);
    } else if (part === 'who') show(<Who r={await api('POST', 'list-subjects', { action: v.action, resource, context, limit: 500 })} />);
    else show(<What r={await api('POST', 'list-objects', { principal: v.principal, action: v.action, resource, context })} />);
  }} /></Panel><section className="panel answer-pane" aria-live="polite" aria-label="Answer"><h2>Answer</h2>{out ?? <p className="empty">The answer appears here.</p>}</section></div>;
}

const Depends = () => <Tag tone="warn">depends on the case</Tag>;
const Who = ({ r }: { r: SubjectList }) => <>
  {r.everyone && <p className="warning">Everybody can: a relationship names all users.</p>}
  {r.policies.length > 0 && <p className="small">These policies can allow it for further people, depending on the case: <Tags of={r.policies} /></p>}
  <Table name="People" rows={r.users} none="Nobody." text={u => u.username + ' ' + u.name} cols={[['Username', u => <Link to={['users', u.id]}>{u.username}</Link>], ['Name', u => u.name], ['', u => u.conditional && <Depends />]]} />
  {!r.complete && <p className="warning">There are more; the list was cut off.</p>}</>;
const What = ({ r }: { r: ObjectList }) => <>
  {r.all && <p className="warning">All objects of this type.</p>}{r.all_conditional && <p><Depends /> possibly all objects of this type.</p>}
  {r.under.length > 0 && <p>Everything inside <Tags of={r.under.map(node)} /></p>}{r.under_conditional.length > 0 && <p><Depends /> everything inside <Tags of={r.under_conditional.map(node)} /></p>}
  {r.except.length > 0 && <p>Except inside {r.except.map(x => <Tag key={node(x)} tone="bad">{node(x)}</Tag>)}</p>}
  <Table name="Objects" none="No single object." rows={[...r.ids.map(id => ({ id, maybe: false })), ...r.conditional_ids.map(id => ({ id, maybe: true }))]} text={o => o.id} cols={[['Object', o => <code>{o.id}</code>], ['', o => o.maybe && <Depends />]]} />
  {!r.complete && <p className="warning">The list was cut off.</p>}</>;

// ------------------------------------------------------------------ what if

function WhatIf({ words: all, remove }: { words: Record<string, string[]>; remove?: string }) {
  const [out, show] = useState<ReactNode>(null), list: (Field | false)[] = [
    { name: 'remove', label: 'Without these relationships', type: 'lines', rows: 2, value: remove ? [remove] : [], placeholder: 'group:ID#member@user:ID', help: 'One per line, as they stand in the graph and in explanations. Roles are relationships too: tenant:ID#role.admin@user:ID.' },
    { name: 'add', label: 'With these besides', type: 'lines', rows: 2, placeholder: 'docs.document:7#viewer@group:ID#member' }, ...useQuestion(all, { principal: 'optional', id: true })];
  return <div className="asking"><Panel note="Nothing is changed: the server answers as if, and then forgets it."><Form list={list} submit="Compare" run={async v => {
    if (!v.remove.length && !v.add.length) throw wrong('Name at least one relationship to take away or to add.');
    const resource = { type: v.type, id: v.id, attributes: v.attributes };
    const [r, names] = await Promise.all([api<Simulation>('POST', 'simulate', {
      remove: v.remove.map(readTuple), add: v.add.map(readTuple), who: { action: v.action, resource },
      requests: v.principal ? [{ principal: v.principal, action: v.action, resource, context: v.context }] : [],
    }), namesAround(v.principal)]);
    show(<Compared r={r} object={v.type + ':' + v.id} names={names} />);
  }} /></Panel><section className="panel answer-pane" aria-live="polite" aria-label="Answer"><h2>Answer</h2>{out ?? <p className="empty">The answers before and after appear here.</p>}</section></div>;
}

/** Answers now and then, and who loses or gains by it. */
export function Compared({ r, object, names, people = true }: { r: Simulation; object?: string; names?: Names; people?: boolean }) {
  const [a, b] = [r.before[0], r.after[0]], table = (title: string, l: Simulation['lost'], none: string, maybe: string) => <><h3>{title}</h3><Table name={title} rows={l} none={none} cols={[['Username', u => <Link to={['users', u.id]}>{u.username}</Link>], ['Name', u => u.name], ['', u => u.conditional && <Tag tone="warn">{maybe}</Tag>]]} /></>;
  return <>
    {a && b && <><p className={a.result === b.result ? 'notice' : 'warning'}>{a.result === b.result ? 'The answer stays the same.' : 'The answer changes from ' + a.result + ' to ' + b.result + '.'}</p>
      <h3>Now <State of={a.result} /></h3><More label="Why"><Decision d={a} object={object} names={names} /></More><h3>Then <State of={b.result} /></h3><More label="Why" open={a.result !== b.result}><Decision d={b} object={object} names={names} /></More></>}
    {people && <>{table('Who loses it', r.lost, 'Nobody loses it.', 'still can in some cases')}{table('Who gains it', r.gained, 'Nobody gains it.', 'depends on the case')}{!r.complete && <p className="warning">More people can do this than were compared.</p>}</>}
  </>;
}

/** Asks a question of one version of an application's policies, beside the active one. */
export function TryVersion({ app, version, model }: { app: App; version: number; model: Model }) {
  const [out, show] = useState<ReactNode>(null);
  const all = Object.fromEntries(Object.entries(model.types ?? {}).map(([t, x]) => [app.slug + '.' + t, Object.keys(x.actions ?? {})]));
  const list = useQuestion(all, { principal: 'required', id: true });
  return <div className="asking"><Form list={list} submit="Ask both" run={async v => {
    const [r, names] = await Promise.all([api<Simulation>('POST', 'simulate', { versions: { [app.slug]: version }, requests: [{ principal: v.principal, action: v.action, resource: { type: v.type, id: v.id, attributes: v.attributes }, context: v.context }] }), namesAround(v.principal)]);
    show(<Compared r={r} object={v.type + ':' + v.id} names={names} people={false} />);
  }} /><div aria-live="polite">{out ?? <p className="empty">The answers of the active version and of this one appear here.</p>}</div></div>;
}

// ------------------------------------------------------------------ graph

function GraphPage({ type = 'user', id = '' }: { type?: string; id?: string }) {
  const form = useRef<HTMLFormElement>(null);
  const find = async (kind: 'user' | 'group') => {
    const v = await ask({ title: kind === 'user' ? 'A person' : 'A group', submit: 'Show', form: [{ name: 'id', label: kind === 'user' ? 'Username or email' : 'Name of the group', type: kind, required: true }], run: v => v });
    if (v) go('explorer', 'graph', kind, v.id);
  };
  return <><form ref={form} key={type + id} className="row panel" onSubmit={ev => { ev.preventDefault(); const [t, i] = ev.currentTarget.querySelectorAll('input'); go('explorer', 'graph', t!.value.trim(), i!.value.trim()); }}>
    <input aria-label="Type" defaultValue={type} required placeholder="user, group, tenant or docs.document" /><input aria-label="ID" defaultValue={id} required placeholder="ID" /><button className="primary">Show</button>
    <Button onClick={() => find('user')}>Find a person</Button><Button onClick={() => find('group')}>Find a group</Button></form>
    {!id ? <Empty>Name an object, person or group. You see what it reaches and who reaches it.</Empty> :
      <Load of={() => Promise.all([true, false].map(up => get<Graph>('graph', { type, id, up })))} on={[type, id]}>{([up, down]) => {
        const names = { ...up!.names, ...down!.names }, start = type + ':' + id;
        const part = (title: string, g: Graph, upward: boolean) => <Panel title={title}>{g.edges.length ? <><Picture edges={g.edges} start={start} names={names} upward={upward} />{!g.complete && <p className="warning">Only a part is shown.</p>}
          <More label="As a list"><Table name={title} rows={g.edges} text={tuple} cols={[['Relationship', x => <code>{tuple(x as any)}</code>], ['Until', x => <When at={x.expires_at} none="always" />], ['From', x => x.source || 'by hand'], ['', x => <Link to={['explorer', 'whatif', tuple(x as any)]}>What if?</Link>]]} /></More></> : <p className="empty">Nothing.</p>}</Panel>;
        return <>{part('What it reaches', up!, true)}{part('Who reaches it', down!, false)}</>;
      }}</Load>}</>;
}

/** Draws relationships from left to right by their distance from the start. */
function Picture({ edges, start, names, upward }: { edges: Edge[]; start: string; names: Names; upward: boolean }) {
  const pos = new Map<string, [number, number]>([[start, [0, 0]]]), rows = [1], key = (n: { type: string; id: string }) => n.type + ':' + n.id, name = (k: string) => names[k] ?? names[k.slice(k.indexOf(':') + 1)] ?? k.slice(k.indexOf(':') + 1);
  const shown = edges.slice(0, 120);
  for (const x of shown) {
    const to = key(upward ? x.object : x.subject), col = x.depth + 1;
    if (pos.has(to)) continue;
    pos.set(to, [col, rows[col] ?? 0]);
    rows[col] = (rows[col] ?? 0) + 1;
  }
  const W = 260, H = 60, w = 176, cut = (s: string) => s.length > 24 ? s.slice(0, 23) + '…' : s;
  const height = Math.max(...Array.from(rows, x => x ?? 0)) * H + 10, width = rows.length * W - (W - w) + 10;
  const xy = (k: string) => { const [c, r] = pos.get(k)!; return [c * W + 5, r * H + 5] as const; };
  const open = (k: string) => { const i = k.indexOf(':'); location.hash = at('explorer', 'graph', k.slice(0, i), k.slice(i + 1)); };
  return <div className="scroll" tabIndex={0} role="region" aria-label="Drawing"><svg className="graph" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Relationships; the same as a list below" width={width} height={height}>
    <defs><marker id={'arrow' + upward} viewBox="0 0 8 8" refX="8" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 8 4 0 8z" className="tip" /></marker></defs>
    {shown.map((x, i) => {
      const a = key(upward ? x.subject : x.object), b = key(upward ? x.object : x.subject);
      if (!pos.has(a) || !pos.has(b)) return null;
      const [ax, ay] = xy(a), [bx, by] = xy(b), x1 = ax + w, y1 = ay + 21, y2 = by + 21;
      return <g key={i}><path className={x.expires_at ? 'passing' : undefined} d={bx > ax ? `M${x1} ${y1}C${x1 + 40} ${y1} ${bx - 40} ${y2} ${bx} ${y2}` : `M${ax + w / 2} ${ay + 42}C${ax + w / 2} ${ay + 60} ${bx + w / 2} ${by + 60} ${bx + w / 2} ${by + 42}`} markerEnd={`url(#arrow${upward})`} />
        <text x={bx > ax ? bx - 8 : bx + w / 2} y={y2 - 6} textAnchor="end">{x.relation}</text></g>;
    })}
    {[...pos.keys()].map(k => { const [x, y] = xy(k); return <g key={k} className="stop" onClick={() => open(k)}><rect x={x} y={y} width={w} height={42} rx={6} className={k === start ? 'start' : undefined} /><text x={x + 10} y={y + 18}>{cut(name(k))}</text><text x={x + 10} y={y + 33} className="sub">{cut(k.slice(0, k.indexOf(':')))}</text><title>{k}</title></g>; })}
  </svg></div>;
}
