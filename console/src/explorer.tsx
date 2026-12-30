// The explorer: may somebody do this and why, who can, what else, what somebody has, what would be if, and a drawing.
import { useState, type ReactNode } from 'react';
import { api, at, called, can, canAll, chain, get, go, kinds, kindWord, me, nameless, node, obligation, p, plain, readTuple, tuple, useData, useName, words, wrong, type Paged } from './lib';
import type { App, AuthzDecision, Delegation, Edge, Finding, Graph, Model, Obligation, ObjectList, Path, Permission, Ref, RoleRow, Simulation, SubjectList, Tuple, Version } from './types';
import { Delegations, Source } from './account';
import { Icon } from './icons';
import { ID, Named, Party, Readable, RoleName, Thing, refOf } from './names';
import { Existing, Said, Several } from './relations';
import { Attributes, Facets, Select, TypeOptions, Value, groups, objects, people, roles, typeOf, useModels, type Common, type Source as From, type Words } from './select';
import { Empty, Facts, Form, Head, Json, Link, Load, More, Panel, Table, Tabs, Tag, Wait, When, type Field } from './ui';

const reasons: Record<string, string> = {
  granted: 'A role, a relationship or a policy allows it.', step_up_required: 'A stronger sign-in is needed.', reauthentication_required: 'A fresh sign-in is needed.', approval_required: 'Someone has to approve this first.', no_match: 'Nothing allows it.',
  forbidden: 'A policy forbids it.', no_active_policy: 'The application has published no policies yet.', policy_error: 'A policy could not be evaluated, and that is never a yes.', invalid_input: 'The question does not fit the model.', stale: 'The data is older than the caller demands.',
  unknown_principal: 'There is no such person or service, or the account is not active.', unsupported_obligation: 'It is allowed under a condition that the program does not know.',
};
export const reasonOf = (s: string) => reasons[s] ?? words(s);
const verdicts: Record<string, string> = { allow: 'Yes', deny: 'No', indeterminate: 'Could not tell' };

// ------------------------------------------------------------------ an answer and its reasons

/** From a person to an object, each step by the relation that leads there. */
export function Chain({ of }: { of: Path }) {
  return <ol className="chain">{chain(of).map((s, i) => {
    const r = refOf(s.node) ?? { type: '', id: s.node }, relation = s.by?.startsWith('role ') ? <>role <RoleName of={s.by.slice(5)} /></> : s.by === 'parent' ? 'contains' : plain(s.by ?? '').toLowerCase();
    return <li key={i}>{s.by && <span className="by">{relation}<Icon name="arrow" /></span>}<span className="stop"><small>{kindWord(r.type)}</small>{r.type === 'tenant' ? <b>everything</b> : <Named of={r} />}</span></li>;
  })}</ol>;
}

export const Conditions = ({ of }: { of: Obligation[] }) => <ul>{of.map((o, i) => <li key={i}>{obligation(o)}</li>)}</ul>;
const attribute = (k: string) => { const [root = '', ...rest] = k.split('.'), name = plain(rest.filter(x => x !== 'sys').join(' ')).toLowerCase(); return ({ principal: 'The person’s ', resource: 'The thing’s ', context: rest[0] === 'sys' ? 'Of the sign-in and the moment: ' : 'Sent by the application: ' }[root] ?? '') + name; };
const said = (v: unknown): string => v === undefined ? 'not set' : v === true ? 'yes' : v === false ? 'no' : Array.isArray(v) ? v.join(', ') || 'none' : typeof v === 'object' ? JSON.stringify(v) : String(v);

/** The attributes that policies read, with the values they found. */
function Read({ d }: { d: AuthzDecision }) {
  const x = d.explanation!, from: Record<string, any> = { principal: { ...x.principal?.attributes, kind: x.principal?.kind, username: x.principal?.username }, context: { sys: x.context } };
  const list = [...new Set(x.policies?.flatMap(q => q.reads ?? []))].map(k => [k, k.split('.').reduce<any>((o, s) => o?.[s], from)] as const);
  if (!list.length) return null;
  return <><h3>What these policies looked at</h3><Facts list={list.map(([k, v]) => [attribute(k), v === undefined && k.startsWith('resource') ? <span className="small">as sent with the question</span> : said(v)])} /></>;
}

export function Decision({ d, object }: { d: AuthzDecision; object?: string }) {
  const x = d.explanation, own = x?.policies?.filter(q => !q.id.startsWith('sys.')) ?? [];
  const part = (title: string, list: Path[] | undefined, bad?: boolean) => list && list.length > 0 && <><h3>{title}</h3><ul className="paths">{list.map((r, i) => <li key={i} className={r.granting ? 'granting' : undefined}>
    <Chain of={r} />
    <p>{r.granting && <Tag tone={bad ? 'bad' : 'good'}>{bad ? 'this refuses it' : d.allowed ? 'this allows it' : 'this alone would allow it'}</Tag>}{object && kinds(r, object).map(k => <Tag key={k} tone={k === 'temporary' ? 'warn' : undefined}>{k}</Tag>)}{r.until && <span className="small">until <When at={r.until} /></span>}
      {!bad && object && canAll('tenant:access.read') && <Link to={['explorer', 'whatif', r.via.at(-1)!]}>What if it went away?</Link>}</p></li>)}</ul></>;
  return <div className="decision">
    <p className={'verdict ' + d.result}><Icon name={d.result === 'allow' ? 'ok' : d.result === 'deny' ? 'no' : 'alert'} /><strong>{verdicts[d.result] ?? d.result}</strong> <span>{reasonOf(d.reason)}{d.message && ' ' + d.message}</span></p>
    {x?.detail && x.detail !== d.reason && <p><Readable text={x.detail} /></p>}
    <Facts list={[!!d.obligations?.length && ['Under these conditions', <Conditions of={d.obligations} />], !!d.required?.length && ['It would be allowed with', <Conditions of={d.required} />],
      !!x?.would_grant?.length && ['It would be allowed to whoever is', x.would_grant.map(r => plain(r).toLowerCase()).join(', or ')], !!d.policy_version && ['Policies', 'version ' + d.policy_version], !!x?.delegation?.length && ['Delegated', <ul>{x.delegation.map(s => <li key={s}><Party of={refOf(s) ? s : 'user:' + s} /></li>)}</ul>]]} />
    {x && <>
      {part('Relationships', x.relations)}{part('Roles', x.roles)}{part('Blocked by', x.denials, true)}
      {own.length > 0 && <><h3>Policies that decided</h3><ul className="permits">{own.map(q => <li key={q.id}><Tag tone={q.effect === 'permit' ? 'good' : 'bad'}>{q.effect === 'permit' ? 'allows' : 'forbids'}</Tag> <strong>{plain(q.id)}</strong>{q.description && <p>{q.description}</p>}<More label="As it is written"><pre tabIndex={0}>{q.text}</pre></More></li>)}</ul></>}<Read d={d} />
      {x.errors && <><h3>Policies that failed</h3><ul className="problems">{Object.entries(x.errors).map(([k, v]) => <li key={k}><strong>{plain(k)}: </strong>{v}</li>)}</ul></>}</>}
    <More label="Technical details"><p className="small">The answer as a program gets it, with all that the policies could see.</p><Json of={d} /></More>
  </div>;
}

// ------------------------------------------------------------------ asking

/** Typed facts that only the application knows, asked for if its model names any. */
const facts = (all: Words, type: string, part: 'thing' | 'moment', name: string): Field | false => {
  const of = part === 'thing' ? typeOf(all, type)?.attributes ?? {} : all.find(x => type.startsWith(x.app.slug + '.'))?.model.context ?? {};
  return Object.keys(of).length > 0 && { name, label: part === 'thing' ? 'Facts about the ' + kindWord(type) : 'Facts about the situation', type: 'own', parts: true, view: c => <Attributes key={type} name={c.name} of={of} />, help: 'The application sends these with its question, so they are not known here. Policies can depend on them.' };
};
type Asked = { principal?: string; type?: string; id?: string; action?: string };
/** The parts of a question. Which actions and facts there are follows from the kind of thing. */
function useQuestion(all: Words, want: { principal?: 'required' | 'optional'; id?: boolean }, given: Asked = {}) {
  const types = all.flatMap(x => Object.keys(x.model.types ?? {}).sort().map(t => x.app.slug + '.' + t)), [now, set] = useState<Asked>({ ...given, type: given.type && types.includes(given.type) ? given.type : types[0] });
  const type = now.type!, put = (v: Asked) => set(old => ({ ...old, ...v }));
  const list: (Field | false)[] = [
    !!want.principal && { name: 'principal', label: want.principal === 'optional' ? 'Who (optional)' : 'Who', type: 'pick', from: people(), required: want.principal === 'required', value: given.principal, change: principal => put({ principal }) },
    { name: 'type', label: want.id ? 'Kind of thing' : 'Kind of things', type: 'own', view: c => <><Value name={c.name} value={type} /><select id={c.id} value={type} onChange={ev => put({ type: ev.target.value, id: undefined, action: undefined })}><TypeOptions of={all} /></select></> },
    !!want.id && { name: 'id', label: 'Which one', type: 'own', view: c => <Select key={type} {...c} required from={objects(type, true)} value={type === given.type ? given.id : undefined} change={id => put({ id })} />, required: true },
    { name: 'action', label: 'Wants to', type: 'own', view: c => { const list = Object.keys(typeOf(all, type)?.actions ?? {}), a = now.action && list.includes(now.action) ? now.action : list[0]; return <><Value name={c.name} value={a} /><select id={c.id} value={a} onChange={ev => put({ action: ev.target.value })}>{list.map(x => <option key={x} value={x}>{plain(x)}</option>)}</select></>; } }];
  return { list, more: [facts(all, type, 'thing', 'attributes'), facts(all, type, 'moment', 'context')], now };
}
const Answer = ({ children, none }: { children?: ReactNode; none: string }) => <section className="panel answer-pane" aria-live="polite" aria-label="Answer"><h2>Answer</h2>{children ?? <p className="empty">{none}</p>}</section>;

type Part = 'check' | 'who' | 'what' | 'person' | 'whatif' | 'graph';
const parts: [string, Part, string][] = [['Can somebody?', 'check', 'Whether a person may do something, and why or why not.'], ['Who can?', 'who', 'Everybody who may do something with one thing.'], ['With what?', 'what', 'Every thing with which a person may do something.'],
  ['What somebody has', 'person', 'All access of a person: given directly, through groups, for a while, and what stands out.'], ['What if?', 'whatif', 'What would change without a role, with another relationship, with other facts, or with other policies.'], ['Drawing', 'graph', 'The relationships around a person, a group or a thing.']];
export function Explorer([part = 'check', ...rest]: string[]) {
  const q = useModels(), see = canAll('tenant:access.read'), shown = parts.filter(([, k]) => see || !['person', 'graph'].includes(k));
  let content: ReactNode;
  if (part === 'person') content = <Person id={rest[0]} />;
  else if (!q.data) content = <Wait on={q} />;
  else if (part === 'graph') content = <GraphPage key={rest.join()} all={q.data} type={rest[0]} id={rest[1]} />;
  else if (!q.data.length) content = <Empty action={<Link to={['apps']}>To the applications</Link>}>No application has an active model yet, so there is nothing to ask about.</Empty>;
  else if (part === 'whatif') content = <WhatIf key={rest[0]} all={q.data} remove={rest[0]} />;
  else content = <Question key={part + rest.join()} part={part} all={q.data} given={{ principal: rest[0], type: rest[1], id: rest[2], action: rest[3] }} />;
  return <><Head title="Access explorer" lead={parts.find(([, k]) => k === part)?.[2]} />
    <Tabs now={part} list={shown.map(([t, k]) => [t, 'explorer', k])} />{content}
    <p className="small">Answers come from the same engine that answers your applications, with the relationships and policies of this moment. Questions asked here are not logged as decisions.</p></>;
}

function Question({ part, all, given }: { part: string; all: Words; given: Asked }) {
  const [out, show] = useState<ReactNode>(null), { list, more } = useQuestion(all, { principal: part === 'who' ? undefined : 'required', id: part !== 'what' }, given);
  return <div className="asking"><Panel><Form list={list} advanced={more} submit="Ask" run={async v => {
    const resource = { type: v.type, id: v.id ?? '', attributes: v.attributes }, context = v.context, thing = { type: v.type, id: v.id }, verb = plain(v.action).toLowerCase();
    if (part === 'check') {
      const r = await api<Simulation>('POST', 'simulate', { requests: [{ principal: v.principal, action: v.action, resource, context }] });
      show(<><p>May <strong><Named of={{ type: 'user', id: v.principal }} plain /></strong> {verb} <Thing of={thing} plain />?</p><Decision d={r.before[0]!} object={v.type + ':' + v.id} /></>);
    } else if (part === 'who') { const r = await api('POST', 'list-subjects', { action: v.action, resource, context, limit: 500 }); show(<><p>Who may {verb} <Thing of={thing} plain />?</p><Who r={r} ask={id => ['explorer', 'check', id, v.type, v.id, v.action]} /></>); }
    else { const r = await api('POST', 'list-objects', { principal: v.principal, action: v.action, resource, context }); show(<><p>What may <strong><Named of={{ type: 'user', id: v.principal }} plain /></strong> {verb}?</p><What type={v.type} r={r} ask={id => ['explorer', 'check', v.principal, v.type, id, v.action]} /></>); }
  }} /></Panel><Answer none="The answer appears here.">{out ?? undefined}</Answer></div>;
}

const Verdict = ({ of }: { of: string }) => <Tag tone={of === 'allow' ? 'good' : of === 'deny' ? 'bad' : 'warn'}>{verdicts[of] ?? of}</Tag>;
const Depends = () => <Tag tone="warn">depends on the case</Tag>;
const Who = ({ r, ask }: { r: SubjectList; ask: (id: string) => string[] }) => <>
  {r.everyone && <p className="warning">Everybody can: a relationship names all users.</p>}
  {r.policies.length > 0 && <p className="small">These policies can allow it to further people, depending on the case: {r.policies.map(x => <Tag key={x}>{plain(x)}</Tag>)}</p>}
  <Table name="People" rows={r.users} none="Nobody." text={u => called(u) + ' ' + u.name} cols={[['Username', u => <Link to={['users', u.id]}>{called(u)}</Link>, u => called(u)], ['Name', u => u.name, u => u.name], ['', u => <>{u.conditional && <Depends />}<Link to={ask(u.id)}>Why?</Link></>]]} />
  {!r.complete && <p className="warning">There are more; the list was cut off.</p>}</>;
function What({ type, r, ask }: { type: string; r: ObjectList; ask: (id: string) => string[] }) {
  const inside = (l: Ref[]) => l.map((x, i) => <span key={node(x)}>{i > 0 && ', '}<Thing of={x} /></span>);
  return <>
    {r.all && <p className="warning">With every {kindWord(type)}.</p>}{r.all_conditional && <p><Depends /> possibly with every {kindWord(type)}.</p>}
    {r.under.length > 0 && <p>With everything inside {inside(r.under)}.</p>}{r.under_conditional.length > 0 && <p><Depends /> with everything inside {inside(r.under_conditional)}.</p>}
    {r.except.length > 0 && <p><Tag tone="bad">blocked</Tag> but not inside {inside(r.except)}.</p>}
    <Table name="Things" none="No single one." rows={[...r.ids.map(id => ({ id, maybe: false })), ...r.conditional_ids.map(id => ({ id, maybe: true }))]} cols={[[plain(kindWord(type)), o => <Named of={{ type, id: o.id }} />], ['', o => <>{o.maybe && <Depends />}<Link to={ask(o.id)}>Why?</Link></>]]} />
    {!r.complete && <p className="warning">The list was cut off.</p>}</>;
}

// ------------------------------------------------------------------ all that somebody has

function Person({ id }: { id?: string }) {
  return <><div className="row panel narrow"><div><label htmlFor="whose">Whose access?</label><Select key={id} id="whose" name="" from={people()} value={id} change={v => v && go('explorer', 'person', v)} /></div></div>
    {!id ? <Empty>Choose a person or a service account.</Empty> : <Load of={() => Promise.all([get<Graph>('graph', { type: 'user', id, up: true }), get<Paged<Delegation>>(p`users/${id}/delegations`), get<Paged<Finding>>('analysis')])} on={[id]}>{([g, d, f]) => <Has id={id} g={g} delegations={d.items} findings={f.items.filter(x => x.subject === 'user:' + id)} />}</Load>}</>;
}
function Has({ id, g, delegations, findings }: { id: string; g: Graph; delegations: Delegation[]; findings: Finding[] }) {
  const mine = (e: Edge) => e.subject.type === 'user', blocked = g.edges.filter(e => e.relation.startsWith('denied')), rest = g.edges.filter(e => !blocked.includes(e)), member = rest.filter(e => e.object.type === 'group' && e.relation === 'member');
  const direct = rest.filter(e => mine(e) && !member.includes(e)), others = rest.filter(e => !mine(e) && !member.includes(e)), through = others.filter(e => e.subject.type === 'group'), inside = others.filter(e => e.subject.type !== 'group'), passing = rest.filter(e => e.expires_at);
  const list = (title: string, note: string, l: Edge[], none?: string) => (l.length > 0 || none) && <Panel title={title} note={note}><Table name={title} rows={l} none={none} text={e => (g.names[e.object.id] ?? '') + ' ' + (g.names[node(e.object)] ?? '') + ' ' + e.relation} cols={[['What', e => <Said of={e} />], ['Until', e => <When at={e.expires_at} none="always" />, e => e.expires_at ?? '~'], ['From', e => <Source of={e.source} />], ['', e => <Link to={['explorer', 'whatif', tuple(e)]}>What if not?</Link>]]} /></Panel>;
  const n = (l: unknown[], one: string, more: string) => l.length + ' ' + (l.length === 1 ? one : more);
  return <>
    <p className="notice calm"><Icon name="explorer" />{[n(direct, 'thing given directly', 'things given directly'), n(member, 'group', 'groups'), n(through, 'thing through groups', 'things through groups'), n(passing, 'ends by itself', 'end by themselves'), blocked.length > 0 && n(blocked, 'block', 'blocks')].filter(Boolean).join(' · ')}</p>
    {!g.complete && <p className="warning">There is more than is shown here.</p>}
    {findings.length > 0 && <Panel title="What stands out" actions={<Link to={['analysis']}>Everything that was found</Link>}><ul className="attention">{findings.map((f, i) => <li key={i} className={f.level === 'critical' ? 'bad' : 'warn'}><Icon name="alert" /><span><Readable text={f.detail} /></span>{f.tuple && <Link to={['explorer', 'whatif', tuple(f.tuple)]}>What if not?</Link>}</li>)}</ul></Panel>}
    {list('Given directly', 'Roles and relationships that name this account itself.', direct, 'Nothing.')}
    {list('Groups', 'Being in a group gives all that the group has.', member, 'In no group.')}
    {list('Through groups', 'What those groups have.', through)}
    {list('Through other things', 'What follows because things lie in others or are related to each other.', inside)}
    {list('Blocked', 'Whatever else is given, this is refused.', blocked)}
    {delegations.length > 0 && <Panel title="Delegated" note="Access that people lent each other for a while."><Delegations list={delegations} end={d => api('DELETE', p`delegations/${d.id}`)} mine={() => can('tenant:access.write')} /></Panel>}
    <p className="small">Policies can allow or refuse more, depending on the case. Ask about one thing to be sure: <Link to={['explorer', 'check', id]}>Can they do something?</Link></p></>;
}

// ------------------------------------------------------------------ what if

/** Permissions of a role to add and to take away in thought. */
function RoleChange({ name }: { name: string }) {
  const [role, choose] = useState<string>(), [add, more] = useState<string[]>([]), [remove, less] = useState<string[]>([]), q = useData(() => Promise.all([get<Paged<RoleRow>>('roles'), get<Paged<Permission>>('permissions/catalog')]));
  if (!q.data) return <><Value name={name} value={undefined} /><Wait on={q} /></>;
  const [all, catalog] = [q.data[0].items, q.data[1].items], now = all.find(r => r.name === role)?.effective ?? [], source = (l: Permission[]): From => ({ one: 'permission', find: async s => ({ items: l.filter(x => (x.name + ' ' + x.category + ' ' + x.description).toLowerCase().includes(s.toLowerCase())).slice(0, 100).map(x => ({ id: x.id, name: x.name, note: x.category })) }) });
  return <div className="where"><Value name={name} value={role && add.length + remove.length ? [{ name: role, add, remove }] : undefined} />
    <label htmlFor={name + 'r'}>Role</label><Select id={name + 'r'} name="" from={roles(r => r.name !== 'owner')} change={v => { choose(v); less([]); }} />
    {role && <><label htmlFor={name + 'a'}>It would also permit</label><Select id={name + 'a'} name="" many from={source(catalog.filter(x => !now.includes(x.id)))} change={more} /><label htmlFor={name + 'd'}>It would no longer permit</label><Select key={role} id={name + 'd'} name="" many from={source(catalog.filter(x => now.includes(x.id)))} change={less} />
      {now.some(x => x.includes('*')) && <p className="small">This role has whole areas, which can only be taken away by changing the role itself.</p>}</>}</div>;
}

function WhatIf({ all, remove }: { all: Words; remove?: string }) {
  const start = remove ? readTuple(remove) : undefined, who = start?.subject.type === 'user' && start.subject.id !== '*' ? start.subject.id : undefined, on = start?.object.type.includes('.') ? start.object : undefined;
  const [out, show] = useState<ReactNode>(null), { list, now } = useQuestion(all, { principal: 'optional', id: true }, { principal: who, type: on?.type, id: on?.id });
  const type = now.type!, app = all.find(x => type.startsWith(x.app.slug + '.'))!, known = Object.assign({}, ...all.map(x => x.model.principal)) as Record<string, string>, see = canAll('tenant:access.read');
  const versions = useData(async () => can('application:read', 'application:' + app.app.id) ? (await get<Paged<Version>>(p`applications/${app.app.id}/versions`)).items.filter(v => !v.active) : [], app.app.id);
  const object = now.id ? { type, id: now.id } : undefined;
  const changes: (Field | false)[] = [
    see && { name: 'remove', label: 'Take away', type: 'own', parts: true, view: (c: Common) => <Existing name={c.name} person={now.principal} object={object} value={start ? [start] : []} /> },
    { name: 'add', label: 'Give', type: 'own', parts: true, view: (c: Common) => <Several {...c} all={all} /> }];
  const further: (Field | false)[] = [
    can('tenant:read') && { name: 'roles', label: 'Change what a role permits', type: 'own', parts: true, view: (c: Common) => <RoleChange name={c.name} /> },
    !!now.principal && can('tenant:users.read') && { name: 'person', label: 'Other facts about the person', type: 'own', parts: true, view: (c: Common) => <Facets key={now.principal} name={c.name} known={known} />, help: 'Those that you do not name stay as they are.' },
    facts(all, type, 'thing', 'attributes'), facts(all, type, 'moment', 'context'),
    ...(['thing', 'moment'] as const).map(x => { const f = facts(all, type, x, x === 'thing' ? 'then.attributes' : 'then.context'); return f && { ...f, label: f.label + ' afterwards', help: 'If they would be others than above.' }; }),
    !!versions.data?.length && { name: 'version', label: 'With other policies of ' + app.app.name, type: 'select', options: [{ value: '', label: 'the active ones' }, ...versions.data.map(v => ({ value: v.version, label: 'version ' + v.version + (v.note ? ' – ' + v.note : '') }))] }];
  return <div className="asking"><Panel title="The question"><Form list={[...list, ...changes]} advanced={further} label="Other changes" submit="Compare" run={async v => {
    const other = Object.keys(v['then.attributes'] ?? {}).length > 0 || Object.keys(v['then.context'] ?? {}).length > 0, person = Object.keys(v.person ?? {}).length > 0, taken: Tuple[] = v.remove ?? [], given: Tuple[] = v.add ?? [];
    if (!taken.length && !given.length && !v.roles && !person && !other && !v.version) throw wrong('Say what would be different: take something away, give something, or open the other changes.');
    if (!v.principal && (other || v.version)) throw wrong('Choose a person: other facts and policies are compared for one.');
    const resource = { type: v.type, id: v.id, attributes: v.attributes }, one = { principal: v.principal, action: v.action, resource, context: v.context }, thing = { type: v.type, id: v.id }, verb = plain(v.action).toLowerCase();
    const r = await api<Simulation>('POST', 'simulate', {
      remove: taken, add: given, roles: v.roles, people: person ? [{ id: v.principal, attributes: v.person }] : undefined, versions: v.version ? { [app.app.slug]: Number(v.version) } : undefined, who: v.version ? undefined : { action: v.action, resource },
      requests: v.principal ? [one] : [], instead: v.principal && other ? [{ ...one, resource: { ...resource, attributes: { ...v.attributes, ...v['then.attributes'] } }, context: { ...v.context, ...v['then.context'] } }] : undefined,
    });
    show(<><p>{v.principal ? <>May <strong><Named of={{ type: 'user', id: v.principal }} plain /></strong> {verb} <Thing of={thing} plain />?</> : <>Who may {verb} <Thing of={thing} plain />?</>}</p>
      {taken.length + given.length > 0 && <ul>{taken.map(t => <li key={tuple(t)}>Without: <Said of={t} /></li>)}{given.map(t => <li key={tuple(t)}>With: <Said of={t} /></li>)}</ul>}
      <Compared r={r} object={v.type + ':' + v.id} people={!v.version} /></>);
  }} /></Panel><Answer none="The answers before and after appear here. Nothing is changed by asking.">{out ?? undefined}</Answer></div>;
}

/** Answers now and then, and who loses or gains by it. */
export function Compared({ r, object, people = true }: { r: Simulation; object?: string; people?: boolean }) {
  const [a, b] = [r.before[0], r.after[0]], table = (title: string, l: Simulation['lost'], none: string, maybe: string) => <><h3>{title}</h3><Table name={title} rows={l} none={none} cols={[['Username', u => <Link to={['users', u.id]}>{called(u)}</Link>], ['Name', u => u.name], ['', u => u.conditional && <Tag tone="warn">{maybe}</Tag>]]} /></>;
  return <>
    <p className="supposed"><Icon name="alert" /><strong>Only supposed.</strong> Nothing was changed: the server answered as if, and then forgot it.</p>
    {a && b && <><p className={a.result === b.result ? 'notice' : 'warning'}>{a.result === b.result ? 'The answer stays the same.' : 'The answer changes from “' + verdicts[a.result] + '” to “' + verdicts[b.result] + '”.'}</p>
      <h3>Now <Verdict of={a.result} /></h3><More label="Why"><Decision d={a} object={object} /></More><h3>Then <Verdict of={b.result} /></h3><More label="Why" open={a.result !== b.result}><Decision d={b} object={object} /></More></>}
    {people && <>{table('Who loses it', r.lost, 'Nobody loses it.', 'still can in some cases')}{table('Who gains it', r.gained, 'Nobody gains it.', 'depends on the case')}{!r.complete && <p className="warning">More people can do this than were compared.</p>}</>}
  </>;
}

/** Asks a question of one version of an application's policies, beside the active one. */
export function TryVersion({ app, version, model }: { app: App; version: number; model: Model }) {
  const [out, show] = useState<ReactNode>(null), { list, more } = useQuestion([{ app, model }], { principal: 'required', id: true });
  return <div className="asking"><Form list={list} advanced={more} submit="Ask both" run={async v => {
    const r = await api<Simulation>('POST', 'simulate', { versions: { [app.slug]: version }, requests: [{ principal: v.principal, action: v.action, resource: { type: v.type, id: v.id, attributes: v.attributes }, context: v.context }] });
    show(<Compared r={r} object={v.type + ':' + v.id} people={false} />);
  }} /><div aria-live="polite">{out ?? <p className="empty">The answers of the active version and of this one appear here.</p>}</div></div>;
}

// ------------------------------------------------------------------ drawing

function GraphPage({ all, type = 'user', id = '' }: { all: Words; type?: string; id?: string }) {
  const [kind, set] = useState(type), show = (id?: string) => { if (id) go('explorer', 'graph', kind, id); };
  return <><div className="row panel narrow"><div><label htmlFor="kind">Around what</label><select id="kind" value={kind} onChange={ev => { const k = ev.target.value; if (k === 'tenant') go('explorer', 'graph', k, me().tenant.id); else set(k); }}><option value="user">A person</option><option value="group">A group</option><option value="tenant">The whole organization</option><TypeOptions of={all} /></select></div>
    {kind !== 'tenant' && <div><label htmlFor="which">{'Which ' + kindWord(kind)}</label><Select key={kind} id="which" name="" from={kind === 'user' ? people() : kind === 'group' ? groups : objects(kind, true)} value={kind === type ? id : undefined} change={show} /></div>}</div>
    {!id ? <Empty>Choose a person, a group or a thing. You see what it reaches and who reaches it.</Empty> :
      <Load of={() => Promise.all([true, false].map(up => get<Graph>('graph', { type, id, up })))} on={[type, id]}>{([up, down]) => {
        const start = type + ':' + id;
        const part = (title: string, g: Graph, upward: boolean) => <Panel title={title}>{g.edges.length ? <><Picture edges={g.edges} start={start} upward={upward} names={{ ...up!.names, ...down!.names }} />{!g.complete && <p className="warning">Only a part is shown.</p>}
          <More label="As a list"><Table name={title} rows={g.edges} text={e => (g.names[e.object.id] ?? g.names[node(e.object)] ?? '') + ' ' + e.relation + ' ' + (g.names[e.subject.id] ?? '')} cols={[['Relationship', x => <Said of={x} />], ['Until', x => <When at={x.expires_at} none="always" />], ['From', x => <Source of={x.source} />], ['', x => <Link to={['explorer', 'whatif', tuple(x)]}>What if not?</Link>]]} /></More></> : <p className="empty">Nothing.</p>}</Panel>;
        return <><h2><Thing of={{ type, id }} plain />{type === 'tenant' && <ID of={id} />}</h2>{part('What it reaches', up!, true)}{part('Who reaches it', down!, false)}</>;
      }}</Load>}</>;
}

/** The name in the drawing. Whatever has none is named after its kind. */
const Caption = ({ of: r, names, ...at }: { of: Ref; names: Record<string, string>; x: number; y: number }) => { const have = names[r.id] || names[node(r)], asked = useName(have ? null : r), s = r.type === 'tenant' ? 'The organization' : have || asked || nameless(r); return <text {...at}>{s.length > 24 ? s.slice(0, 23) + '…' : s}</text>; };

/** Draws relationships from left to right by their distance from the start. */
function Picture({ edges, start, names, upward }: { edges: Edge[]; start: string; names: Record<string, string>; upward: boolean }) {
  const pos = new Map<string, [number, number]>([[start, [0, 0]]]), rows = [1], key = (n: Ref) => n.type + ':' + n.id;
  const shown = edges.slice(0, 120);
  for (const x of shown) {
    const to = key(upward ? x.object : x.subject), col = x.depth + 1;
    if (pos.has(to)) continue;
    pos.set(to, [col, rows[col] ?? 0]);
    rows[col] = (rows[col] ?? 0) + 1;
  }
  const W = 260, H = 60, w = 176;
  const height = Math.max(...Array.from(rows, x => x ?? 0)) * H + 10, width = rows.length * W - (W - w) + 10;
  const xy = (k: string) => { const [c, r] = pos.get(k)!; return [c * W + 5, r * H + 5] as const; }, label = (r: string) => r === 'parent' ? 'contains' : plain(r.replace(/^role\./, '')).toLowerCase();
  return <div className="scroll" tabIndex={0} role="region" aria-label="Drawing"><svg className="graph" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Relationships; the same as a list below" width={width} height={height}>
    <defs><marker id={'arrow' + upward} viewBox="0 0 8 8" refX="8" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 8 4 0 8z" className="tip" /></marker></defs>
    {shown.map((x, i) => {
      const a = key(upward ? x.subject : x.object), b = key(upward ? x.object : x.subject);
      if (!pos.has(a) || !pos.has(b)) return null;
      const [ax, ay] = xy(a), [bx, by] = xy(b), x1 = ax + w, y1 = ay + 21, y2 = by + 21;
      return <g key={i}><path className={x.expires_at ? 'passing' : undefined} d={bx > ax ? `M${x1} ${y1}C${x1 + 40} ${y1} ${bx - 40} ${y2} ${bx} ${y2}` : `M${ax + w / 2} ${ay + 42}C${ax + w / 2} ${ay + 60} ${bx + w / 2} ${by + 60} ${bx + w / 2} ${by + 42}`} markerEnd={`url(#arrow${upward})`} />
        <text x={bx > ax ? bx - 8 : bx + w / 2} y={y2 - 6} textAnchor="end">{label(x.relation)}</text></g>;
    })}
    {[...pos.keys()].map(k => { const [x, y] = xy(k), r = refOf(k)!; return <g key={k} className="stop" onClick={() => { location.hash = at('explorer', 'graph', r.type, r.id); }}><rect x={x} y={y} width={w} height={42} rx={6} className={k === start ? 'start' : undefined} /><Caption of={r} names={names} x={x + 10} y={y + 18} /><text x={x + 10} y={y + 33} className="sub">{plain(kindWord(r.type))}</text></g>; })}
  </svg></div>;
}
