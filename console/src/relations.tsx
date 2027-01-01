// Relationships: saying them as sentences, and putting one together by choosing.
import { useEffect, useState } from 'react';
import { get, kindWord, me, plain, useData } from './lib';
import type { Edge, Graph, Ref, Node, Tuple } from './types';
import { Named, Party, RoleName, Thing } from './names';
import { Select, TypeOptions, Value, Where, groups, objects, people, roles, subjects, typeOf, type Common, type Words } from './select';
import { Tag, When } from './ui';
import { tr, trn } from './i18n.ts';

/** Who, as the beginning of a sentence. */
const Subject = ({ of: s }: { of: Node }) => s.type === 'user' && !s.relation ? s.id === '*' ? <>{tr`Everybody who is signed in`}</> : <Party of={'user:' + s.id} /> : s.relation ? <Named of={s} /> : <Thing of={s} />;
/** A relationship as a sentence: “ana is viewer of Document Budget”. */
export function Said({ of: t }: { of: Pick<Tuple, 'object' | 'relation' | 'subject'> }) {
  const r = t.relation, many = !!t.subject.relation || t.subject.type === 'user' && t.subject.id === me().user.id;
  if (r === 'parent') return <>{tr`${<Thing of={t.object} />} is in ${<Thing of={t.subject} />}`}</>;
  if (r === 'denied' || r.startsWith('denied.')) { const what = r === 'denied' ? tr`everything` : tr`“${plain(r.slice(7))}”`, who = <Subject of={t.subject} />, on = <Thing of={t.object} />; return <>{many ? tr`${who} are blocked from ${<strong>{what}</strong>} on ${on}` : tr`${who} is blocked from ${<strong>{what}</strong>} on ${on}`}</>; }
  if (r.startsWith('role.')) { const who = <Subject of={t.subject} />, role = <strong><RoleName of={r.slice(5)} link /></strong>, on = <Thing of={t.object} />; return <>{many ? tr`${who} have the role ${role} for ${on}` : tr`${who} has the role ${role} for ${on}`}</>; }
  const who = <Subject of={t.subject} />, what = <strong>{plain(r).toLowerCase()}</strong>, on = <Thing of={t.object} />;
  return <>{many ? tr`${who} are ${what} of ${on}` : tr`${who} is ${what} of ${on}`}</>;
}

// ------------------------------------------------------------------ putting one together

const own = (app: string, form: string) => { const [t = '', rel] = form.split('#'); return { type: t === 'user' || t === 'group' ? t : app + '.' + t, relation: rel }; };
const formName = (form: string) => { if (form === 'user') return tr`A person`; if (form === 'user:*') return tr`Everybody who is signed in`; const [t = '', rel] = form.split('#'); return !rel ? tr`A ${plain(t).toLowerCase()}` : rel === 'member' ? tr`The members of a ${plain(t).toLowerCase()}` : tr`Whoever is ${plain(rel).toLowerCase()} of a ${plain(t).toLowerCase()}`; };

/** Asks only for what the model allows: a kind of thing, which one, the relation, and who. */
export function Relationship({ name, all, wide, id, change: tell }: Omit<Common, 'name'> & { name?: string; all: Words; /** Also groups and roles. */ wide?: boolean; change?: (v: { value?: Tuple; problem?: string }) => void }) {
  const types = all.flatMap(x => Object.keys(x.model.types ?? {}).sort().map(t => x.app.slug + '.' + t)), [type, setType] = useState(wide ? 'group' : types[0] ?? ''), [object, setObject] = useState<string>(), [rel, setRel] = useState(''), [form, setForm] = useState(''), [who, setWho] = useState<string>();
  const [scope, setScope] = useState<Ref | undefined>({ type: 'tenant', id: me().tenant.id }), [role, setRole] = useState<string>(), [holder, setHolder] = useState<Node>();
  const app = type.split('.')[0]!, model = typeOf(all, type), relations = type === 'group' ? ['member', 'manager'] : Object.keys(model?.relations ?? {}), blocks = type === 'group' ? [] : ['denied', ...Object.keys(model?.actions ?? {}).map(a => 'denied.' + a)];
  const relation = relations.includes(rel) || blocks.includes(rel) ? rel : relations[0] ?? blocks[0]!, forms = type === 'group' || blocks.includes(relation) ? ['user', 'group#member', ...(blocks.includes(relation) ? ['user:*'] : [])] : model?.relations?.[relation]?.subjects ?? [];
  const now = forms.includes(form) ? form : forms[0] ?? 'user', s = own(app, now);
  const change = (t: string) => { setType(t); setObject(undefined); setRel(''); setForm(''); setWho(undefined); setRole(undefined); setHolder(undefined); setScope({ type: 'tenant', id: me().tenant.id }); };
  const value: Tuple | undefined = (type === 'role' ? role && scope && holder && { object: scope, relation: 'role.' + role, subject: holder } : object && (who || now === 'user:*') && { object: { type, id: object }, relation, subject: { type: s.type, id: now === 'user:*' ? '*' : who!, ...(s.relation && { relation: s.relation }) } }) || undefined;
  const missing = tr`The relationship is not complete: ${type === 'role' ? !role ? tr`choose the role.` : !scope ? tr`say where it counts.` : tr`choose who has it.` : !object ? tr`choose the ${kindWord(type)}.` : tr`choose who it is about.`}`;
  const problem = value ? undefined : missing;
  useEffect(() => tell?.({ value, problem }), [JSON.stringify(value), problem]);
  return <div className="where">{name && <Value name={name} value={value} problem={problem} />}
    <label htmlFor={id + 't'}>{tr`Kind`}</label><select id={id + 't'} value={type} onChange={ev => change(ev.target.value)}>{wide && <option value="group">{tr`Group membership`}</option>}{wide && <option value="role">{tr`Role assignment`}</option>}<TypeOptions of={all} /></select>
    {type === 'role' ? <><label htmlFor={id + 'r'}>{tr`Role`}</label><Select id={id + 'r'} name="" from={roles()} change={setRole} /><label htmlFor={id + 'w'}>{tr`Applies to`}</label><Where id={id + 'w'} name="" change={setScope} /><label htmlFor={id + 's'}>{tr`Person or group`}</label><Select id={id + 's'} name="" from={subjects} change={setHolder} /></>
      : <><label htmlFor={id + 'o'}>{tr`Which ${kindWord(type)}`}</label><Select key={type} id={id + 'o'} name="" from={type === 'group' ? groups : objects(type, true)} change={setObject} />
        <label htmlFor={id + 'l'}>{tr`Relation`}</label><select id={id + 'l'} value={relation} onChange={ev => { setRel(ev.target.value); setWho(undefined); }}>{relations.map(r => <option key={r} value={r}>{r === 'parent' ? tr`Is inside` : plain(r)}</option>)}{blocks.length > 0 && <optgroup label={tr`Blocks`}>{blocks.map(r => <option key={r} value={r}>{r === 'denied' ? tr`Blocked from everything` : tr`Blocked from “${plain(r.slice(7))}”`}</option>)}</optgroup>}</select>
        <label htmlFor={id + 'k'}>{tr`Who or what`}</label><select id={id + 'k'} value={now} onChange={ev => { setForm(ev.target.value); setWho(undefined); }}>{forms.map(f => <option key={f} value={f}>{formName(f)}</option>)}</select>
        {now !== 'user:*' && <Select key={type + relation + now} id={id + 's'} name="" label={formName(now)} from={s.type === 'user' ? people() : s.type === 'group' ? groups : objects(s.type, true)} change={setWho} />}</>}
  </div>;
}

/** Any number of relationships that do not exist. */
export function Several({ name, id, all }: Common & { all: Words }) {
  const [list, set] = useState<{ n: number; value?: Tuple; problem?: string }[]>([]), [next, count] = useState(0);
  return <><Value name={name} value={list.map(x => x.value)} problem={list.find(x => x.problem)?.problem} />{list.map((x, i) => <fieldset key={x.n} className="plain several"><legend className="sr">{tr`Relationship ${i + 1}`}</legend><Relationship id={id + x.n} all={all} wide change={v => set(l => l.map(y => y.n === x.n ? { n: y.n, ...v } : y))} /><button type="button" className="quiet" onClick={() => set(list.filter(y => y !== x))}>{tr`Remove this one`}</button></fieldset>)}
    <button type="button" onClick={() => { set([...list, { n: next }]); count(next + 1); }}>{list.length ? tr`Add another` : tr`Add a relationship or role`}</button></>;
}

/** Existing relationships around a person and an object, to take some away in thought. */
export function Existing({ name, person, object, value }: { name: string; person?: string; object?: Ref; value: Tuple[] }) {
  const key = (t: Tuple) => JSON.stringify([t.object, t.relation, t.subject]), [chosen, choose] = useState(value), [text, filter] = useState('');
  const q = useData(async () => {
    const graphs = await Promise.all([person && get<Graph>('graph', { type: 'user', id: person, up: true }), object && get<Graph>('graph', { type: object.type, id: object.id })]), out = new Map<string, Edge>(), names: Record<string, string> = {};
    for (const g of graphs) if (g) { Object.assign(names, g.names); for (const e of g.edges) out.set(key(e), e); }
    return { list: [...out.values()], names };
  }, person, object);
  const list = q.data?.list ?? [], known = new Set(list.map(key)), word = (r: Ref) => (q.data?.names[r.id] ?? q.data?.names[r.type + ':' + r.id] ?? r.id) + ' ' + kindWord(r.type);
  const hits = list.filter(t => !text || (word(t.object) + ' ' + t.relation + ' ' + word(t.subject)).toLowerCase().includes(text.toLowerCase())), rows: Tuple[] = [...chosen.filter(t => !known.has(key(t))), ...hits];
  const on = (t: Tuple) => chosen.some(x => key(x) === key(t));
  return <><Value name={name} value={chosen.map(({ object, relation, subject }) => ({ object, relation, subject }))} />
    {!person && !object && !chosen.length ? <p className="small">{tr`Choose a person or an object above to see what they have now.`}</p> : <>
      {list.length > 8 && <input type="search" aria-label={tr`Filter relationships`} placeholder={tr`Filter`} value={text} onChange={ev => filter(ev.target.value)} />}
      <div className="tall">{rows.slice(0, 100).map(t => <label key={key(t)} className="check"><input type="checkbox" checked={on(t)} onChange={() => choose(on(t) ? chosen.filter(x => key(x) !== key(t)) : [...chosen, t])} /><span><Said of={t} />{t.expires_at && <> <Tag>{tr`Until ${<When at={t.expires_at} />}`}</Tag></>}</span></label>)}</div>
      {rows.length > 100 && <p className="small">{trn(rows.length, 'The first 100 of # are shown. Filter for the others.', 'The first 100 of # are shown. Filter for the others.')}</p>}{q.error ? <p className="error-text">{q.error.message}</p> : !q.data ? <p className="small" role="status">{tr`Loading …`}</p> : !rows.length && <p className="small">{tr`They have nothing that could be removed.`}</p>}</>}</>;
}
