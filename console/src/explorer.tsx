// The explorer: may somebody do this and why, who can, what else, what somebody has, what would be if, and a drawing.
import { useState, type ReactNode } from 'react';
import { lower, relationWord, word, capital, api, at, called, can, canAll, chain, get, go, kinds, kindWord, me, nameless, node, obligation, p, plain, readTuple, tuple, useData, useName, words, wrong, type Paged } from './lib';
import type { App, AuthzDecision, Delegation, Edge, Finding, Graph, Model, Obligation, ObjectList, Path, Permission, Ref, RoleRow, Simulation, SubjectList, Tuple, Version } from './types';
import { Delegations, Source } from './account';
import { Icon, type IconName } from './icons';
import { ID, Named, Party, Readable, RoleName, Thing, refOf } from './names';
import { Existing, Said, Several } from './relations';
import { Attributes, Facets, Select, TypeOptions, Value, groups, objects, people, roles, typeOf, useModels, type Common, type Source as From, type Words } from './select';
import { Avatar, Empty, Facts, Figure, Form, Go, Head, Json, Lead, Link, Load, More, Panel, State, Table, Tag, Wait, When, type Field } from './ui';
import { comma, either, tr } from './i18n.ts';

const reasons: Record<string, string> = {
  granted: tr`A role, a relationship or a policy allows it.`, step_up_required: tr`A stronger sign-in is needed.`, reauthentication_required: tr`A fresh sign-in is needed.`, approval_required: tr`Someone has to approve this first.`, no_match: tr`Nothing allows it.`,
  forbidden: tr`A policy forbids it.`, no_active_policy: tr`The application has no published policies yet.`, policy_error: tr`A policy could not be evaluated, so access is not given.`, invalid_input: tr`The request does not fit the model.`, stale: tr`The data is older than the caller demands.`,
  unknown_principal: tr`There is no such person or service.`, disabled: tr`The account is not active, so nothing is allowed.`, limit_exceeded: tr`The request is larger than allowed, so there is no answer.`,
  delegation_invalid: tr`The delegation is not valid here.`, not_delegated: tr`The person did not delegate this.`, center_unreachable: tr`The agent cannot reach the server, and may not answer this alone.`, unsupported_obligation: tr`It is allowed under a condition that the program does not know.`,
};
/** Why, as the engine tells it: it calls whoever asks “the principal”. */
const sentence = (s: string) => { const t = s.replace(/^the principal\b/, 'the account'); return t[0]!.toUpperCase() + t.slice(1); };
export const reasonOf = (s: string) => reasons[s] ?? words(s);
const verdicts: Record<string, string> = { allow: tr`Allowed`, deny: tr`Denied`, indeterminate: tr`No decision` };

// ------------------------------------------------------------------ an answer and its reasons

/** From a person to an object, each step by the relation that leads there. */
export function Chain({ of }: { of: Path }) {
  return <ol className="chain">{chain(of).map((s, i) => {
    const r = refOf(s.node) ?? { type: '', id: s.node }, relation = s.by?.startsWith('role ') ? <>{tr`role ${<RoleName of={s.by.slice(5)} />}`}</> : s.by === 'parent' ? tr`contains` : lower(relationWord(s.by ?? ''));
    return <li key={i}>{s.by && <span className="by">{relation}</span>}<span className="stop"><small>{kindWord(r.type)}</small>{r.type === 'tenant' ? <b>{tr`Everything`}</b> : <Named of={r} />}</span></li>;
  })}</ol>;
}

export const Conditions = ({ of }: { of: Obligation[] }) => <ul>{of.map((o, i) => <li key={i}>{obligation(o)}</li>)}</ul>;
const attribute = (k: string) => { const [root = '', ...rest] = k.split('.'), name = plain(rest.filter(x => x !== 'sys').join(' ')).toLowerCase(); return { principal: tr`Of the person: ${name}`, resource: tr`Of the thing: ${name}`, context: rest[0] === 'sys' ? tr`Of the sign-in and the moment: ${name}` : tr`Sent by the application: ${name}` }[root] ?? name; };
const said = (v: unknown): string => v === undefined ? tr`not set` : v === true ? tr`yes` : v === false ? tr`no` : Array.isArray(v) ? v.join(comma) || tr`none` : typeof v === 'object' ? JSON.stringify(v) : String(v);

/** The attributes that policies read, with the values they found. */
function Read({ d }: { d: AuthzDecision }) {
  const x = d.explanation!, from: Record<string, any> = { principal: { ...x.principal?.attributes, kind: x.principal?.kind, username: x.principal?.username }, context: { sys: x.context } };
  const list = [...new Set(x.policies?.flatMap(q => q.reads ?? []))].map(k => [k, k.split('.').reduce<any>((o, s) => o?.[s], from)] as const);
  if (!list.length) return null;
  return <><h3>{tr`What the policies read`}</h3><Facts list={list.map(([k, v]) => [attribute(k), v === undefined && k.startsWith('resource') ? <span className="small">{tr`as sent with the request`}</span> : said(v)])} /></>;
}

export function Decision({ d, object }: { d: AuthzDecision; object?: string }) {
  const x = d.explanation, own = x?.policies?.filter(q => !q.id.startsWith('sys.')) ?? [];
  const part = (title: string, list: Path[] | undefined, bad?: boolean) => list && list.length > 0 && <><h3>{title}</h3><ul className="paths">{list.map((r, i) => <li key={i} className={r.granting ? 'granting' : undefined}>
    <Chain of={r} />
    <p>{r.granting && <Tag tone={bad ? 'bad' : 'good'}>{bad ? tr`Blocks it` : d.allowed ? tr`Grants it` : tr`Would grant it alone`}</Tag>}{object && kinds(r, object).map(k => <Tag key={k} tone={k === tr`temporary` ? 'warn' : undefined}>{capital(k)}</Tag>)}{r.until && <span className="small">{tr`until ${<When at={r.until} />}`}</span>}
      {!bad && object && canAll('tenant:access.read') && <Link to={['explorer', 'whatif', r.via.at(-1)!]}>{tr`Preview removing it`}</Link>}</p></li>)}</ul></>;
  return <div className="decision">
    <div className={'verdict ' + d.result}><Icon name={d.result === 'allow' ? 'ok' : d.result === 'deny' ? 'no' : 'alert'} /><div><strong>{verdicts[d.result] ?? d.result}</strong><p>{reasonOf(d.reason)}{d.message && ' ' + d.message}</p></div></div>
    {x?.detail && x.detail !== d.reason && d.reason !== 'no_match' && <p><Readable text={sentence(x.detail)} /></p>}
    <Facts list={[!!d.obligations?.length && [tr`Conditions`, <Conditions of={d.obligations} />], !!d.required?.length && [tr`Would be allowed with`, <Conditions of={d.required} />],
      !!x?.would_grant?.length && [d.allowed ? tr`Allowed for` : tr`Would be allowed for`, either(x.would_grant.map(r => plain(r).toLowerCase()))], !!d.policy_version && [tr`Policies`, tr`Version ${d.policy_version}`], !!x?.delegation?.length && [tr`Delegated by`, <ul className="bare">{x.delegation.map(s => <li key={s}><Party of={refOf(s) ? s : 'user:' + s} /></li>)}</ul>]]} />
    {x && <>
      {part(tr`Relationships`, x.relations)}{part(tr`Roles`, x.roles)}{part(tr`Blocked by`, x.denials, true)}
      {own.length > 0 && <><h3>{tr`Policies that decided`}</h3><ul className="permits">{own.map(q => <li key={q.id}><Tag tone={q.effect === 'permit' ? 'good' : 'bad'}>{q.effect === 'permit' ? tr`Allows` : tr`Forbids`}</Tag> <strong>{plain(q.id)}</strong>{q.description && <p>{q.description}</p>}<More label={tr`Show the policy`}><pre tabIndex={0}>{q.text}</pre></More></li>)}</ul></>}<Read d={d} />
      {x.errors && <><h3>{tr`Policies that failed`}</h3><ul className="problems">{Object.entries(x.errors).map(([k, v]) => <li key={k}><strong>{plain(k)}: </strong>{v}</li>)}</ul></>}</>}
    <More label={tr`Show the response`}><p className="small">{tr`The response as your application gets it, with everything the policies could read.`}</p><Json of={d} /></More>
  </div>;
}

// ------------------------------------------------------------------ asking

/** Typed facts that only the application knows, asked for if its model names any. */
const facts = (all: Words, type: string, part: 'thing' | 'moment', name: string): Field | false => {
  const of = part === 'thing' ? typeOf(all, type)?.attributes ?? {} : all.find(x => type.startsWith(x.app.slug + '.'))?.model.context ?? {};
  return Object.keys(of).length > 0 && { name, label: part === 'thing' ? tr`Attributes of the ${kindWord(type)}` : tr`Context`, type: 'own', parts: true, view: c => <Attributes key={type} name={c.name} of={of} />, help: tr`Your application sends these with its request, so they are not known here. Policies can depend on them.` };
};
type Asked = { principal?: string; type?: string; id?: string; action?: string };
/** The parts of a question. Which actions and facts there are follows from the kind of thing. */
function useQuestion(all: Words, want: { principal?: 'required' | 'optional'; id?: boolean }, given: Asked = {}) {
  const types = all.flatMap(x => Object.keys(x.model.types ?? {}).sort().map(t => x.app.slug + '.' + t)), [now, set] = useState<Asked>({ ...given, type: given.type && types.includes(given.type) ? given.type : types[0] });
  const type = now.type!, put = (v: Asked) => set(old => ({ ...old, ...v }));
  const list: (Field | false)[] = [
    !!want.principal && { name: 'principal', label: want.principal === 'optional' ? tr`Person or service (optional)` : tr`Person or service`, type: 'pick', from: people(), required: want.principal === 'required', value: given.principal, change: principal => put({ principal }) },
    { name: 'type', label: tr`Object type`, type: 'own', view: c => <><Value name={c.name} value={type} /><select id={c.id} value={type} onChange={ev => put({ type: ev.target.value, id: undefined, action: undefined })}><TypeOptions of={all} /></select></> },
    !!want.id && { name: 'id', label: tr`Object`, type: 'own', view: c => <Select key={type} {...c} required from={objects(type, true)} value={type === given.type ? given.id : undefined} change={id => put({ id })} />, required: true },
    { name: 'action', label: tr`Action`, type: 'own', view: c => { const list = Object.keys(typeOf(all, type)?.actions ?? {}), a = now.action && list.includes(now.action) ? now.action : list[0]; return <><Value name={c.name} value={a} /><select id={c.id} value={a} onChange={ev => put({ action: ev.target.value })}>{list.map(x => <option key={x} value={x}>{plain(x)}</option>)}</select></>; } }];
  return { list, more: [facts(all, type, 'thing', 'attributes'), facts(all, type, 'moment', 'context')], now };
}
const Answer = ({ children, title, icon, none }: { children?: ReactNode; title: string; icon: IconName; none: string }) => <section className="answer-pane" aria-live="polite" aria-label={tr`Answer`}>{children ?? <Empty icon={icon} title={title}>{none}</Empty>}</section>;

type Part = 'check' | 'who' | 'what' | 'person' | 'whatif' | 'graph';
const parts: [string, Part, string][] = [[tr`Check access`, 'check', tr`Can a person do something, and why or why not?`], [tr`Who has access`, 'who', tr`Everyone who can do something with one object.`], [tr`What they can access`, 'what', tr`Every object with which a person can do something.`],
  [tr`All access of a person`, 'person', tr`Everything a person holds: directly, through groups and for a limited time.`], [tr`Simulate a change`, 'whatif', tr`See who would lose or gain access before you change a role, a relationship or a policy.`], [tr`Graph`, 'graph', tr`The relationships around a person, a group or an object.`]];
export function Explorer([part = 'check', ...rest]: string[]) {
  const q = useModels(), see = canAll('tenant:access.read'), shown = parts.filter(([, k]) => see || !['person', 'graph'].includes(k));
  let content: ReactNode;
  if (part === 'person') content = <Person id={rest[0]} />;
  else if (!q.data) content = <Wait on={q} />;
  else if (part === 'graph') content = <GraphPage key={rest.join()} all={q.data} type={rest[0]} id={rest[1]} />;
  else if (!q.data.length) content = <Empty icon="explorer" title={tr`Nothing to explore yet`} action={<Go to={['apps']}>{tr`Open applications`}</Go>}>{tr`No application has published policies, so there is no access to check.`}</Empty>;
  else if (part === 'whatif') content = <WhatIf key={rest[0]} all={q.data} remove={rest[0]} />;
  else content = <Question key={part + rest.join()} part={part} all={q.data} given={{ principal: rest[0], type: rest[1], id: rest[2], action: rest[3] }} />;
  return <><Head title={tr`Access explorer`} lead={parts.find(([, k]) => k === part)?.[2]} tabs={{ now: part, list: shown.map(([t, k]) => [t, 'explorer', k]) }} />{content}</>;
}

function Question({ part, all, given }: { part: string; all: Words; given: Asked }) {
  const [out, show] = useState<ReactNode>(null), { list, more } = useQuestion(all, { principal: part === 'who' ? undefined : 'required', id: part !== 'what' }, given);
  const [title, none] = part === 'check' ? [tr`Check one request`, tr`Choose a person, an object and an action. The answer comes from the engine that decides for your applications, and shows every reason.`] : part === 'who' ? [tr`See who has access`, tr`Choose an object and an action to list everyone who can do it.`] : [tr`See what someone can access`, tr`Choose a person, a type of object and an action to list every object.`];
  return <><Form bar list={list} advanced={more} label={tr`Attributes and context`} submit={part === 'check' ? tr`Check` : tr`Show`} run={async v => {
    const resource = { type: v.type, id: v.id ?? '', attributes: v.attributes }, context = v.context, thing = { type: v.type, id: v.id }, verb = plain(v.action).toLowerCase();
    if (part === 'check') {
      const r = await api<Simulation>('POST', 'simulate', { requests: [{ principal: v.principal, action: v.action, resource, context }] });
      show(<><h2 className="question">{tr`Can ${<Named of={{ type: 'user', id: v.principal }} plain />} ${verb} ${<Thing of={thing} plain />}?`}</h2><Decision d={r.before[0]!} object={v.type + ':' + v.id} /></>);
    } else if (part === 'who') { const r = await api('POST', 'list-subjects', { action: v.action, resource, context, limit: 500 }); show(<><h2 className="question">{tr`Who can ${verb} ${<Thing of={thing} plain />}?`}</h2><Who r={r} ask={id => ['explorer', 'check', id, v.type, v.id, v.action]} /></>); }
    else { const r = await api('POST', 'list-objects', { principal: v.principal, action: v.action, resource, context }); show(<><h2 className="question">{tr`What can ${<Named of={{ type: 'user', id: v.principal }} plain />} ${verb}?`}</h2><What type={v.type} r={r} ask={id => ['explorer', 'check', v.principal, v.type, id, v.action]} /></>); }
  }} /><Answer icon="explorer" title={title!} none={none!}>{out ?? undefined}</Answer></>;
}

const Depends = () => <Tag tone="warn">{tr`Depends on the situation`}</Tag>;
const Who = ({ r, ask }: { r: SubjectList; ask: (id: string) => string[] }) => <>
  {r.everyone && <p className="warning">{tr`Everybody can: a relationship names all users.`}</p>}
  {r.policies.length > 0 && <p className="small">{tr`Policies can allow it to further people, depending on the situation: ${r.policies.map(x => <Tag key={x}>{plain(x)}</Tag>)}`}</p>}
  <Table name={tr`People`} rows={r.users} none={<Empty icon="users" title={tr`Nobody has this access`} />} text={u => called(u) + ' ' + u.name} cols={[[tr`Person or service`, u => <Lead mark={<Avatar name={u.name || called(u)} />} note={u.name && called(u)}><Link to={['users', u.id]}>{u.name || called(u)}</Link></Lead>, u => u.name || called(u)], [tr`Condition`, u => u.conditional ? <Depends /> : <span className="none">{tr`Always`}</span>, u => +u.conditional], ['', u => <Go to={ask(u.id)}>{tr`Explain`}</Go>]]} />
  {!r.complete && <p className="warning">{tr`There are more; the list was cut off.`}</p>}</>;
function What({ type, r, ask }: { type: string; r: ObjectList; ask: (id: string) => string[] }) {
  const inside = (l: Ref[]) => l.map((x, i) => <span key={node(x)}>{i > 0 && comma}<Thing of={x} /></span>), kind = kindWord(type);
  const wide: ReactNode[] = [r.all && <>{tr`Every ${kind}.`}</>, r.all_conditional && <>{tr`Possibly every ${kind},`}{' '}<Depends /></>, r.under.length > 0 && <>{tr`Everything inside ${inside(r.under)}.`}</>, r.under_conditional.length > 0 && <>{tr`Everything inside ${inside(r.under_conditional)},`}{' '}<Depends /></>, r.except.length > 0 && <><Tag tone="bad">{tr`Blocked`}</Tag>{' '}{tr`Not inside ${inside(r.except)}.`}</>].filter(Boolean);
  const rows = [...r.ids.map(id => ({ id, maybe: false })), ...r.conditional_ids.map(id => ({ id, maybe: true }))];
  return <>
    {wide.length > 0 && <ul className="wide-access">{wide.map((x, i) => <li key={i}>{x}</li>)}</ul>}
    {(rows.length > 0 || !wide.length) && <Table name={tr`Objects`} none={<Empty icon="explorer" title={tr`No access`}>{tr`There is no ${kind} with which this is possible.`}</Empty>} rows={rows} cols={[[plain(kind), o => <span className="name"><Named of={{ type, id: o.id }} /></span>], [tr`Condition`, o => o.maybe ? <Depends /> : <span className="none">{tr`Always`}</span>], ['', o => <Go to={ask(o.id)}>{tr`Explain`}</Go>]]} />}
    {!r.complete && <p className="warning">{tr`There are more; the list was cut off.`}</p>}</>;
}

// ------------------------------------------------------------------ all that somebody has

function Person({ id }: { id?: string }) {
  return <><div className="toolbar"><div className="filter"><Select key={id} id="whose" name="" label={tr`Person or service account`} placeholder={tr`Choose a person or service account`} from={people()} value={id} change={v => v && go('explorer', 'person', v)} /></div></div>
    {!id ? <Empty icon="users" title={tr`See everything one person can access`}>{tr`Choose a person or a service account.`}</Empty> : <Load of={() => Promise.all([get<Graph>('graph', { type: 'user', id, up: true }), get<Paged<Delegation>>(p`users/${id}/delegations`), get<Paged<Finding>>('analysis')])} on={[id]}>{([g, d, f]) => <Has id={id} g={g} delegations={d.items} findings={f.items.filter(x => x.subject === 'user:' + id)} />}</Load>}</>;
}
const preview = (t: Tuple) => ({ name: tr`Preview removing it`, icon: 'explorer' as const, to: at('explorer', 'whatif', tuple(t)) });
function Has({ id, g, delegations, findings }: { id: string; g: Graph; delegations: Delegation[]; findings: Finding[] }) {
  const mine = (e: Edge) => e.subject.type === 'user', blocked = g.edges.filter(e => e.relation.startsWith('denied')), rest = g.edges.filter(e => !blocked.includes(e)), member = rest.filter(e => e.object.type === 'group' && e.relation === 'member');
  const direct = rest.filter(e => mine(e) && !member.includes(e)), others = rest.filter(e => !mine(e) && !member.includes(e)), through = others.filter(e => e.subject.type === 'group'), inside = others.filter(e => e.subject.type !== 'group'), passing = rest.filter(e => e.expires_at);
  const list = (title: string, note: string, l: Edge[]) => l.length > 0 && <Panel title={title} note={note}><Table name={title} rows={l} text={e => (g.names[e.object.id] ?? '') + ' ' + (g.names[node(e.object)] ?? '') + ' ' + e.relation} menu={e => [preview(e)]} cols={[[tr`Access`, e => <Said of={e} />], [tr`Expires`, e => <When at={e.expires_at} />, e => e.expires_at ?? '~'], [tr`Source`, e => <Source of={e.source} />]]} /></Panel>;
  return <>
    <div className="figures"><Figure label={tr`Direct`} value={direct.length} note={tr`Roles and relationships`} /><Figure label={tr`Groups`} value={member.length} note={tr`Memberships`} /><Figure label={tr`Through groups`} value={through.length} note={tr`Inherited`} /><Figure label={tr`Temporary`} value={passing.length} note={tr`Ends by itself`} /><Figure label={tr`Blocked`} value={blocked.length} note={tr`Always denied`} /></div>
    {!g.complete && <p className="warning">{tr`There is more than is shown here.`}</p>}
    {findings.length > 0 && <Panel title={tr`Needs attention`} actions={<Go tone="quiet" to={['analysis']}>{tr`All insights`}</Go>}><ul className="attention">{findings.map((f, i) => <li key={i} className={f.level === 'critical' ? 'bad' : 'warn'}><Icon name="alert" /><span><Readable text={f.detail} /></span>{f.tuple && <Go to={['explorer', 'whatif', tuple(f.tuple)]}>{tr`Preview removing it`}</Go>}</li>)}</ul></Panel>}
    {!g.edges.length && <Empty icon="roles" title={tr`No access`}>{tr`This account holds no role, group or relationship.`}</Empty>}
    {list(tr`Direct access`, tr`Roles and relationships that name this account itself.`, direct)}
    {list(tr`Groups`, tr`Members have everything that their group has.`, member)}
    {list(tr`Through groups`, tr`What those groups have.`, through)}
    {list(tr`Through other objects`, tr`What follows because objects lie in others or are related to each other.`, inside)}
    {list(tr`Blocked`, tr`Denied, whatever else is given.`, blocked)}
    {delegations.length > 0 && <Panel title={tr`Delegations`} note={tr`Access that people lent each other for a while.`}><Delegations list={delegations} end={d => api('DELETE', p`delegations/${d.id}`)} mine={() => can('tenant:access.write')} /></Panel>}
    <p className="small">{tr`Policies can allow or deny more, depending on the situation. To be sure about one object, ${<Link to={['explorer', 'check', id]}>{tr`check it`}</Link>}.`}</p></>;
}

// ------------------------------------------------------------------ what if

/** Permissions of a role to add and to take away in thought. */
function RoleChange({ name }: { name: string }) {
  const [role, choose] = useState<string>(), [add, more] = useState<string[]>([]), [remove, less] = useState<string[]>([]), q = useData(() => Promise.all([get<Paged<RoleRow>>('roles'), get<Paged<Permission>>('permissions/catalog')]));
  if (!q.data) return <><Value name={name} value={undefined} /><Wait on={q} /></>;
  const [all, catalog] = [q.data[0].items, q.data[1].items], now = all.find(r => r.name === role)?.effective ?? [], source = (l: Permission[]): From => ({ one: tr`permission`, find: async s => ({ items: l.filter(x => (x.name + ' ' + x.category + ' ' + x.description).toLowerCase().includes(s.toLowerCase())).slice(0, 100).map(x => ({ id: x.id, name: x.name, note: x.category })) }) });
  return <div className="where"><Value name={name} value={role && add.length + remove.length ? [{ name: role, add, remove }] : undefined} />
    <label htmlFor={name + 'r'}>{tr`Role`}</label><Select id={name + 'r'} name="" from={roles(r => r.name !== 'owner')} change={v => { choose(v); more([]); less([]); }} />
    {role && <><label htmlFor={name + 'a'}>{tr`Permissions to add`}</label><Select key={role + '+'} id={name + 'a'} name="" many from={source(catalog.filter(x => !now.includes(x.id)))} change={more} /><label htmlFor={name + 'd'}>{tr`Permissions to remove`}</label><Select key={role} id={name + 'd'} name="" many from={source(catalog.filter(x => now.includes(x.id)))} change={less} />
      {now.some(x => x.includes('*')) && <p className="small">{tr`This role allows whole areas. Those can only be removed by changing the role itself.`}</p>}</>}</div>;
}

function WhatIf({ all, remove }: { all: Words; remove?: string }) {
  const start = remove ? readTuple(remove) : undefined, who = start?.subject.type === 'user' && start.subject.id !== '*' ? start.subject.id : undefined, on = start?.object.type.includes('.') ? start.object : undefined;
  const [out, show] = useState<ReactNode>(null), { list, now } = useQuestion(all, { principal: 'optional', id: true }, { principal: who, type: on?.type, id: on?.id });
  const type = now.type!, app = all.find(x => type.startsWith(x.app.slug + '.'))!, known = Object.assign({}, ...all.map(x => x.model.principal)) as Record<string, string>, see = canAll('tenant:access.read');
  const versions = useData(async () => can('application:read', 'application:' + app.app.id) ? (await get<Paged<Version>>(p`applications/${app.app.id}/versions`)).items.filter(v => !v.active) : [], app.app.id);
  const object = now.id ? { type, id: now.id } : undefined;
  const changes: (Field | false)[] = [
    see && { name: 'remove', label: tr`Remove access`, type: 'own', parts: true, view: (c: Common) => <Existing name={c.name} person={now.principal} object={object} value={start ? [start] : []} /> },
    { name: 'add', label: tr`Add access`, type: 'own', parts: true, view: (c: Common) => <Several {...c} all={all} /> }];
  const further: (Field | false)[] = [
    can('tenant:read') && { name: 'roles', label: tr`Change a role`, type: 'own', parts: true, view: (c: Common) => <RoleChange name={c.name} /> },
    !!now.principal && can('tenant:users.read') && { name: 'person', label: tr`Other attributes of the person`, type: 'own', parts: true, view: (c: Common) => <Facets key={now.principal} name={c.name} known={known} />, help: tr`Those you do not name stay as they are.` },
    facts(all, type, 'thing', 'attributes'), facts(all, type, 'moment', 'context'),
    ...(['thing', 'moment'] as const).map(x => { const f = facts(all, type, x, x === 'thing' ? 'then.attributes' : 'then.context'); return f && { ...f, label: tr`${f.label} after the change`, help: tr`If they would differ from those above.` }; }),
    !!versions.data?.length && { name: 'version', label: tr`Policies of ${app.app.name}`, type: 'select', options: [{ value: '', label: tr`Active version` }, ...versions.data.map(v => ({ value: v.version, label: tr`Version ${v.version}${v.note ? ' – ' + v.note : ''}` }))] }];
  return <><Form bar list={list} below={changes} advanced={further} label={tr`More kinds of changes`} submit={tr`Simulate`} run={async v => {
    const other = Object.keys(v['then.attributes'] ?? {}).length > 0 || Object.keys(v['then.context'] ?? {}).length > 0, person = Object.keys(v.person ?? {}).length > 0, taken: Tuple[] = v.remove ?? [], given: Tuple[] = v.add ?? [];
    if (!taken.length && !given.length && !v.roles && !person && !other && !v.version) throw wrong(tr`Choose what would change: remove or add access, or open the other kinds of changes.`);
    if (!v.principal && (other || v.version)) throw wrong(tr`Choose a person: attributes and policies are compared for one person.`);
    const resource = { type: v.type, id: v.id, attributes: v.attributes }, one = { principal: v.principal, action: v.action, resource, context: v.context }, thing = { type: v.type, id: v.id }, verb = plain(v.action).toLowerCase();
    const r = await api<Simulation>('POST', 'simulate', {
      remove: taken, add: given, roles: v.roles, people: person ? [{ id: v.principal, attributes: v.person }] : undefined, versions: v.version ? { [app.app.slug]: Number(v.version) } : undefined, who: v.version ? undefined : { action: v.action, resource },
      requests: v.principal ? [one] : [], instead: v.principal && other ? [{ ...one, resource: { ...resource, attributes: { ...v.attributes, ...v['then.attributes'] } }, context: { ...v.context, ...v['then.context'] } }] : undefined,
    });
    show(<><h2 className="question">{v.principal ? <>{tr`Can ${<Named of={{ type: 'user', id: v.principal }} plain />} ${verb} ${<Thing of={thing} plain />}?`}</> : <>{tr`Who can ${verb} ${<Thing of={thing} plain />}?`}</>}</h2>
      {taken.length + given.length > 0 && <ul className="changes">{taken.map(t => <li key={tuple(t)}><Tag tone="bad">{tr`Removed`}</Tag> <Said of={t} /></li>)}{given.map(t => <li key={tuple(t)}><Tag tone="good">{tr`Added`}</Tag> <Said of={t} /></li>)}</ul>}
      <Compared r={r} object={v.type + ':' + v.id} people={!v.version} /></>);
  }} /><Answer icon="explorer" title={tr`Nothing is changed by simulating`} none={tr`Choose the access in question and what would change. You see the result before and after, and who would lose or gain access.`}>{out ?? undefined}</Answer></>;
}

/** Answers now and then, and who loses or gains by it. */
export function Compared({ r, object, people = true }: { r: Simulation; object?: string; people?: boolean }) {
  const [a, b] = [r.before[0], r.after[0]], table = (title: string, l: Simulation['lost'], none: string, maybe: string) => <Panel title={<>{title} <span className="count-of">{l.length}</span></>}><Table name={title} rows={l} none={none} cols={[[tr`Person or service`, u => <Lead mark={<Avatar name={u.name || called(u)} />} note={u.name && called(u)}><Link to={['users', u.id]}>{u.name || called(u)}</Link></Lead>], [tr`Condition`, u => u.conditional ? <Tag tone="warn">{maybe}</Tag> : <span className="none">{tr`Always`}</span>]]} /></Panel>;
  return <>
    <p className="supposed"><Icon name="alert" />{tr`${<strong>{tr`Simulation.`}</strong>} Nothing was changed.`}</p>
    {a && b && <><div className="then"><div><span className="small">{tr`Now`}</span><State of={a.result} /></div><Icon name="arrow" /><div><span className="small">{tr`After the change`}</span><State of={b.result} /></div><p>{a.result === b.result ? tr`The answer stays the same.` : tr`The answer changes.`}</p></div>
      <More label={tr`Explain the answer now`}><Decision d={a} object={object} /></More><More label={tr`Explain the answer after the change`} open={a.result !== b.result}><Decision d={b} object={object} /></More></>}
    {people && <div className="split">{table(tr`Would lose access`, r.lost, tr`Nobody would lose access.`, tr`Still possible in some situations`)}{table(tr`Would gain access`, r.gained, tr`Nobody would gain access.`, tr`Depends on the situation`)}</div>}{people && !r.complete && <p className="warning">{tr`More people have this access than were compared.`}</p>}
  </>;
}

/** Asks a question of one version of an application's policies, beside the active one. */
export function TryVersion({ app, version, model }: { app: App; version: number; model: Model }) {
  const [out, show] = useState<ReactNode>(null), { list, more } = useQuestion([{ app, model }], { principal: 'required', id: true });
  return <><Form bar list={list} advanced={more} label={tr`Attributes and context`} submit={tr`Compare versions`} run={async v => {
    const r = await api<Simulation>('POST', 'simulate', { versions: { [app.slug]: version }, requests: [{ principal: v.principal, action: v.action, resource: { type: v.type, id: v.id, attributes: v.attributes }, context: v.context }] });
    show(<Compared r={r} object={v.type + ':' + v.id} people={false} />);
  }} /><div aria-live="polite">{out ?? <Empty>{tr`The answers of the active version and of this one appear here.`}</Empty>}</div></>;
}

// ------------------------------------------------------------------ drawing

function GraphPage({ all, type = 'user', id = '' }: { all: Words; type?: string; id?: string }) {
  const [kind, set] = useState(type), show = (id?: string) => { if (id) go('explorer', 'graph', kind, id); };
  return <div className="graph-page"><div className="toolbar"><select aria-label={tr`Center of the graph`} value={kind} onChange={ev => { const k = ev.target.value; if (k === 'tenant') go('explorer', 'graph', k, me().tenant.id); else set(k); }}><option value="user">{tr`Person`}</option><option value="group">{tr`Group`}</option><option value="tenant">{tr`The whole organization`}</option><TypeOptions of={all} /></select>
    {kind !== 'tenant' && <div className="filter"><Select key={kind} id="which" name="" label={tr`Which ${kindWord(kind)}`} placeholder={tr`Choose a ${kindWord(kind)}`} from={kind === 'user' ? people() : kind === 'group' ? groups : objects(kind, true)} value={kind === type ? id : undefined} change={show} /></div>}</div>
    {!id ? <Empty icon="explorer" title={tr`See how access is connected`}>{tr`Choose a person, a group or an object. The graph shows what it reaches and who reaches it.`}</Empty> :
      <Load of={() => Promise.all([true, false].map(up => get<Graph>('graph', { type, id, up })))} on={[type, id]}>{([up, down]) => {
        const start = type + ':' + id;
        const part = (title: string, none: string, g: Graph, upward: boolean) => <Panel title={title}>{g.edges.length ? <><Picture edges={g.edges} start={start} upward={upward} names={{ ...up!.names, ...down!.names }} />{!g.complete && <p className="warning">{tr`Only a part is shown.`}</p>}
          <More label={tr`Show as a list`}><Table name={title} rows={g.edges} text={e => (g.names[e.object.id] ?? g.names[node(e.object)] ?? '') + ' ' + e.relation + ' ' + (g.names[e.subject.id] ?? '')} menu={x => [preview(x)]} cols={[[tr`Relationship`, x => <Said of={x} />], [tr`Expires`, x => <When at={x.expires_at} />], [tr`Source`, x => <Source of={x.source} />]]} /></More></> : <Empty>{none}</Empty>}</Panel>;
        return <><h2 className="question"><Thing of={{ type, id }} plain />{type === 'tenant' && <ID of={id} />}</h2>{part(type === 'user' ? tr`What this person can reach` : type === 'tenant' ? tr`What the organization belongs to` : tr`What it can reach`, tr`It has no access to anything.`, up!, true)}{(type !== 'user' || down!.edges.length > 0) && part(tr`Who can reach ${type === 'user' ? tr`this person` : tr`it`}`, tr`Nothing has a relationship to it.`, down!, false)}</>;
      }}</Load>}</div>;
}

/** The name in the drawing. Whatever has none is named after its kind. */
const Caption = ({ of: r, names, ...at }: { of: Ref; names: Record<string, string>; x: number; y: number }) => { const have = names[r.id] || names[node(r)], asked = useName(have ? null : r), s = r.type === 'tenant' ? tr`The organization` : have || asked || nameless(r); return <text {...at}>{s.length > 24 ? s.slice(0, 23) + '…' : s}</text>; };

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
  const xy = (k: string) => { const [c, r] = pos.get(k)!; return [c * W + 5, r * H + 5] as const; }, label = (r: string) => r === 'parent' ? tr`contains` : lower(r.startsWith('role.') ? word(r.slice(5)) : relationWord(r));
  return <div className="graph-box" tabIndex={0} role="region" aria-label={tr`Graph`}><svg className="graph" viewBox={`0 0 ${width} ${height}`} role="img" aria-label={tr`Relationships; the same as a list below`} width={width} height={height}>
    <defs><marker id={'arrow' + upward} viewBox="0 0 8 8" refX="8" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 8 4 0 8z" className="tip" /></marker></defs>
    {shown.map((x, i) => {
      const a = key(upward ? x.subject : x.object), b = key(upward ? x.object : x.subject);
      if (!pos.has(a) || !pos.has(b)) return null;
      const [ax, ay] = xy(a), [bx, by] = xy(b), x1 = ax + w, y1 = ay + 21, y2 = by + 21;
      return <g key={i}><path className={x.expires_at ? 'passing' : undefined} d={bx > ax ? `M${x1} ${y1}C${x1 + 40} ${y1} ${bx - 40} ${y2} ${bx} ${y2}` : `M${ax + w / 2} ${ay + 42}C${ax + w / 2} ${ay + 60} ${bx + w / 2} ${by + 60} ${bx + w / 2} ${by + 42}`} markerEnd={`url(#arrow${upward})`} />
        <text x={bx > ax ? bx - 8 : bx + w / 2} y={y2 - 6} textAnchor="end">{label(x.relation)}</text></g>;
    })}
    {[...pos.keys()].map(k => { const [x, y] = xy(k), r = refOf(k)!; return <g key={k} className="stop" onClick={() => { location.hash = at('explorer', 'graph', r.type, r.id); }}><rect x={x} y={y} width={w} height={42} rx={6} className={k === start ? 'start' : undefined} /><Caption of={r} names={names} x={x + 10} y={y + 18} /><text x={x + 10} y={y + 33} className="sub">{capital(kindWord(r.type))}</text></g>; })}
  </svg></div>;
}
