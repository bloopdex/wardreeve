// Choosing something by its name: people, groups, roles, applications and what is in them. Nobody types an ID.
import { useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import { word, capital, called, get, kindWord, local, me, nameless, p, plain, some, useData, useName, type Paged } from './lib';
import { Icon, type IconName } from './icons';
import type { Client, ConnectionInfo, Group, Kind, Object as Thing, Ref, RoleRow, User, Webhook } from './schema';
import type { App, Model, Version } from './types';
import { comma, tr, trn } from './i18n.ts';

/** One thing to choose. value is what the form gets; without it the ID. */
export type Item = { id: string; name: string; /** what it is, if there are several kinds */ type?: string; note?: string; icon?: IconName; value?: unknown };
export type Source = { /** what one chooses, such as “person” */ one: string; /** its type, to find the name of what is chosen already */ type?: string; find: (q: string, after?: string) => Promise<{ items: Item[]; next?: string }>; /** makes an item of what was typed, where something new is fine */ free?: (typed: string) => Item };
type Given = string | Item | undefined | null;

// ------------------------------------------------------------------ what there is to choose from

const page = 20;
const person = (u: User): Item => ({ id: u.id, name: called(u), note: [u.name !== called(u) && u.name, u.email].filter(Boolean).join(comma) || (u.kind === 'service' ? tr`Service account` : ''), icon: u.kind === 'service' ? 'services' : 'users' });
const group = (g: Group): Item => ({ id: g.id, name: g.name, note: word(g.kind) + (g.description ? ' – ' + g.description : ''), icon: 'groups' });
/** Lists that come whole are searched here. */
const whole = <T,>(one: string, type: string, load: () => Promise<T[]>, item: (x: T) => Item): Source => ({ one, type, find: async q => ({ items: (await load()).map(item).filter(x => (x.name + ' ' + x.id + ' ' + (x.note ?? '')).toLowerCase().includes(q.toLowerCase())).slice(0, 200) }) });

export const people = (kind?: 'human' | 'service'): Source => ({ one: kind === 'service' ? tr`service account` : tr`person`, type: 'user', find: async (search, after) => { const r = await get<Paged<User>>('users', { search, kind, limit: page, after }); return { items: r.items.map(person), next: r.next }; } });
export const groups: Source = { one: tr`group`, type: 'group', find: async (search, after) => { const r = await get<Paged<Group>>('groups', { search, limit: page, after }); return { items: r.items.map(group), next: r.next }; } };
export const roles = (fit: (r: RoleRow) => boolean = () => true): Source => whole(tr`role`, 'role', async () => (await get<Paged<RoleRow>>('roles')).items.filter(fit), r => ({ id: r.name, name: r.settings.title || word(r.name), note: r.description, icon: 'roles' }));
export const applications: Source = whole(tr`application`, 'application', async () => (await get<Paged<App>>('applications')).items, a => ({ id: a.id, name: a.name, note: a.slug, icon: 'apps' }));
/** Clients of every application. */
export const clients = (fit: (c: Client) => boolean = () => true): Source => whole(tr`client`, 'client', async () => (await Promise.all((await get<Paged<App>>('applications')).items.map(a => get<Paged<Client>>(p`applications/${a.id}/clients`)))).flatMap(x => x.items).filter(fit), c => ({ id: c.client_id, name: c.settings.client_name, note: c.app_name, icon: 'apps' }));
export const connections: Source = whole(tr`identity provider`, 'connection', async () => (await get<Paged<ConnectionInfo>>('connections')).items, c => ({ id: c.id, name: c.name, icon: 'connections' }));
export const hooks: Source = whole(tr`webhook`, 'webhook', async () => (await get<Paged<Webhook>>('webhooks')).items, w => ({ id: w.id, name: w.url, icon: 'webhooks' }));
export const events: Source = whole(tr`event`, 'event', async () => (await get<Paged<Kind>>('events')).items, k => ({ id: k.type, name: k.name, note: k.category, icon: 'audit' }));
/** Objects of an application's type, such as docs.document. Those without a name are found by the beginning of their ID. */
export const objects = (type: string, free?: boolean): Source => {
  const [app, own] = type.split('.') as [string, string], item = (id: string, name?: string): Item => ({ id, name: name || nameless({ type, id }), icon: 'apps' });
  return { one: kindWord(type), type, free: free ? typed => ({ ...item(typed), note: tr`not known here yet` }) : undefined,
    find: async (q, after) => { const r = await get<Paged<Thing>>(p`applications/${app}/objects`, { q, type: own, limit: page, after }); return { items: r.items.map(x => item(x.id, x.name)), next: r.next }; } };
};
/** People and groups together, with the value a relationship wants. */
export const subjects: Source = { one: tr`person or group`, find: async (q, after) => {
  const [u, g] = (after ? JSON.parse(after) : ['', '']) as (string | null)[], none = { items: [] as Item[], next: undefined }, may = { users: u !== null, groups: g !== null };
  const [a, b] = await Promise.all([may.users ? people().find(q, u || undefined) : none, may.groups ? groups.find(q, g || undefined) : none]);
  return { items: [...a.items.map(x => ({ ...x, value: { type: 'user', id: x.id } })), ...b.items.map(x => ({ ...x, value: { type: 'group', id: x.id, relation: 'member' } }))], next: a.next || b.next ? JSON.stringify([a.next ?? null, b.next ?? null]) : undefined };
} };

// ------------------------------------------------------------------ the field

/** What a composed field gives to the form: read() finds it by its name. */
export function Value({ name, value, problem }: { name: string; value: unknown; problem?: string }) {
  const box = useRef<HTMLInputElement>(null), now = value === undefined || value === null ? '' : JSON.stringify(value), was = useRef(now);
  // A hidden field says nothing when it changes, and the form around it has to know that there is something to save.
  useEffect(() => { if (was.current !== now) { was.current = now; box.current!.dispatchEvent(new Event('input', { bubbles: true })); } }, [now]);
  return <input ref={box} type="hidden" name={name} value={now} data-problem={problem} />;
}
export type Common = { id: string; name: string; required?: boolean; 'aria-describedby'?: string; placeholder?: string };

const given = (x: Given): Item | undefined => typeof x === 'string' ? x ? { id: x, name: '' } : undefined : x ?? undefined;
type Props = { from: Source; many?: boolean; value?: Given | Given[]; change?: (v: any) => void; label?: string } & Common;

/**
 * A text field with the matches below it. Arrows choose, Enter takes, Escape closes; it asks the server a
 * moment after the last key, and for more when the end of the list is chosen.
 */
export function Select({ from, many, value, change, label, name, required, ...common }: Props) {
  const [chosen, choose] = useState<Item[]>(() => (Array.isArray(value) ? value : [value]).map(given).filter(x => !!x)), [text, type] = useState(() => many ? '' : chosen[0]?.name ?? '');
  const [found, find] = useState<{ q: string; items: Item[]; next?: string } | null>(null), [open, unfold] = useState(false), [state, tell] = useState<'' | 'busy' | string>(''), [pick, point] = useState(-1);
  const list = useId(), box = useRef<HTMLInputElement>(null), wanted = useRef(0), timer = useRef(0), one = many ? undefined : chosen[0];
  // A preset thing may come without its name.
  const named = useName(one && !one.name && from.type ? { type: from.type, id: one.id } : null), shown = one && !text ? one.name || named || (named === null ? nameless({ type: from.type!, id: one.id }) : '') : text;
  useEffect(() => () => clearTimeout(timer.current), []);

  const ask = async (q: string, after?: string) => {
    const n = ++wanted.current;
    tell('busy');
    try {
      const r = await from.find(q, after);
      if (n !== wanted.current) return;
      find(old => ({ q, items: after && old ? [...old.items, ...r.items] : r.items, next: r.next }));
      tell('');
      if (!after) point(q && r.items.length ? 0 : -1);
      box.current?.closest('.pick')?.querySelector('.offer')?.scrollIntoView({ block: 'nearest' });
    } catch (x) { if (n === wanted.current) tell((x as Error).message); }
  };
  const look = (q: string, wait = 200) => { clearTimeout(timer.current); wanted.current++; tell('busy'); unfold(true); timer.current = setTimeout(() => ask(q), wait) as unknown as number; };
  const give = (l: Item[]) => { choose(l); change?.(many ? l.map(val) : l[0] && val(l[0])); };
  const val = (x: Item) => x.value ?? x.id;
  const take = (x: Item) => {
    if (many) { if (!chosen.some(y => y.id === x.id)) give([...chosen, x]); type(''); } else { give([x]); type(x.name); }
    unfold(false);
    point(-1);
    box.current?.focus();
  };
  const typed = text.trim(), rest = found?.items.filter(x => !many || !chosen.some(y => y.id === x.id)) ?? [];
  const free = from.free && typed && !one && state === '' && found?.q === typed && !rest.some(x => x.id === typed) ? from.free(typed) : undefined;
  const options: (Item | 'more')[] = [...rest, ...(free ? [free] : []), ...(found?.next ? ['more' as const] : [])];
  const act = (o?: Item | 'more') => { if (o === 'more') ask(found!.q, found!.next); else if (o) take(o); };
  const key = (ev: KeyboardEvent) => {
    if (ev.nativeEvent.isComposing) return;
    const step = { ArrowDown: 1, ArrowUp: -1 }[ev.key];
    if (step) { ev.preventDefault(); if (!open) look(one ? '' : typed, 0); else if (options.length) point((pick + step + options.length + (pick < 0 && step < 0 ? 1 : 0)) % options.length); }
    else if (ev.key === 'Enter' && open && state === 'busy') ev.preventDefault(); // what is shown still belongs to what was typed before
    else if (ev.key === 'Enter' && open && options[pick]) { ev.preventDefault(); act(options[pick]); }
    else if (ev.key === 'Escape' && open) { ev.preventDefault(); ev.stopPropagation(); unfold(false); }
    else if (ev.key === 'Backspace' && many && !text && chosen.length) give(chosen.slice(0, -1));
  };
  // Leaving the field with a name that fits exactly one thing takes it.
  const leave = () => {
    unfold(false);
    if (!one && typed) { const same = rest.filter(x => x.name.toLowerCase() === typed.toLowerCase()); if (same.length === 1) take1(same[0]!); }
  };
  const take1 = (x: Item) => { if (many) { give([...chosen, x]); type(''); } else { give([x]); type(x.name); } };
  return <div className="pick" onBlur={ev => { if (!ev.currentTarget.contains(ev.relatedTarget)) leave(); }}>
    <Value name={name} value={many ? chosen.length ? chosen.map(val) : undefined : one && val(one)} problem={!(many ? 0 : one) && typed ? tr`Choose ${some(from.one)} from the list.` : required && !chosen.length ? tr`Choose ${some(from.one)}.` : undefined} />
    {many && chosen.length > 0 && <ul className="chosen">{chosen.map(x => <li key={x.id}><Chip of={x} from={from} /><button type="button" className="quiet" aria-label={tr`Remove ${x.name || tr`it`}`} onClick={() => { give(chosen.filter(y => y !== x)); box.current?.focus(); }}><Icon name="no" /></button></li>)}</ul>}
    <input {...common} ref={box} type="text" role="combobox" aria-label={label} aria-expanded={open} aria-controls={open ? list : undefined} aria-activedescendant={open && pick >= 0 ? list + pick : undefined} aria-autocomplete="list" autoComplete="off" autoCapitalize="none" spellCheck={false}
      required={required && !chosen.length} placeholder={common.placeholder ?? tr`Search for ${some(from.one)}`} value={shown}
      onChange={ev => { if (one) give([]); type(ev.target.value); look(ev.target.value.trim()); }} onClick={() => { if (!open) look(one ? '' : typed, 0); }} onKeyDown={key} />
    {one && !required && <button type="button" className="quiet clear" aria-label={tr`Clear`} onClick={() => { give([]); type(''); box.current?.focus(); }}><Icon name="no" /></button>}
    {open && <div className="offer">
      <ul id={list} role="listbox" aria-label={tr`${capital(from.one)} to choose`}>{options.map((o, i) => <li key={o === 'more' ? 'more' : o.id} id={list + i} role="option" aria-selected={i === pick} onMouseDown={ev => ev.preventDefault()} onMouseMove={() => { if (i !== pick) point(i); }} onClick={() => act(o)}>
        {o === 'more' ? <em>{tr`Show more`}</em> : <>{o.icon && <Icon name={o.icon} />}<span>{o === free ? tr`Use “${typed}”` : o.name}</span>{o.note && <small>{o.note}</small>}</>}</li>)}</ul>
      <p role="status" className="small">{state === 'busy' ? tr`Searching …` : state ? <span className="error-text">{state}</span> : !options.length ? found?.q ? tr`No ${from.one} matches “${found.q}”.` : tr`Nothing to choose from yet.` : <span className="sr">{trn(options.length, '# to choose from', '# to choose from')}</span>}</p></div>}
  </div>;
}
const Chip = ({ of: x, from }: { of: Item; from: Source }) => { const n = useName(x.name || !(x.type ?? from.type) ? null : { type: (x.type ?? from.type)!, id: x.id }); return <>{x.name || n || '…'}</>; };

// ------------------------------------------------------------------ what applications speak about

export type Words = { app: App; model: Model }[];
/** The active models of all applications that the person may see. */
export async function models(): Promise<Words> {
  const out = await Promise.all((await get<Paged<App>>('applications')).items.map(async app => {
    if (!app.active_version) return null;
    try { return { app, model: (await get<Version & { model: Model }>(p`applications/${app.id}/versions/${app.active_version}`)).model }; } catch { return null; /* not visible to this person */ }
  }));
  return out.filter(x => !!x);
}
export const useModels = () => useData(models);
/** Every type as a choice, by application: “Document”. */
export function TypeOptions({ of }: { of: Words }) {
  return <>{of.map(({ app, model }) => <optgroup key={app.id} label={app.name}>{Object.keys(model.types ?? {}).sort().map(t => <option key={t} value={app.slug + '.' + t}>{plain(t)}</option>)}</optgroup>)}</>;
}
export const typeOf = (all: Words, type: string) => { const [a, t] = type.split('.'); return all.find(x => x.app.slug === a)?.model.types?.[t!]; };

// ------------------------------------------------------------------ where a role counts

/** The whole organization, one application, one group, or one object of an application. */
export function Where({ value, only, change, name, required, id, ...common }: Common & { value?: Ref; /** What a role can be given on. */ only?: string[]; change?: (r?: Ref) => void }) {
  const all = useModels(), [kind, set] = useState(value?.type ?? 'tenant'), [place, put] = useState<Ref | undefined>(value ?? { type: 'tenant', id: me().tenant.id });
  const say = (r?: Ref) => { put(r); change?.(r); }, fits = (t: string) => !only || only.includes(t);
  return <div className="where"><Value name={name} value={place} problem={place ? undefined : tr`Choose the ${kindWord(kind)}.`} />
    <select {...common} id={id} value={kind} onChange={ev => { const k = ev.target.value; set(k); say(k === 'tenant' ? { type: 'tenant', id: me().tenant.id } : undefined); }}>
      <option value="tenant">{tr`The whole organization`}</option>{fits('application') && <option value="application">{tr`One application`}</option>}{fits('group') && <option value="group">{tr`One group`}</option>}
      {all.data && <TypeOptions of={all.data.map(x => ({ ...x, model: { types: Object.fromEntries(Object.entries(x.model.types ?? {}).filter(([t]) => fits(x.app.slug + '.' + t))) } })).filter(x => Object.keys(x.model.types).length)} />}
      {kind.includes('.') && !all.data && <option value={kind}>{capital(kindWord(kind))}</option>}</select>
    {kind !== 'tenant' && <Select key={kind} id={id + 'o'} name={name + '-of'} label={tr`Which ${kindWord(kind)}`} required from={kind === 'application' ? applications : kind === 'group' ? groups : objects(kind)} value={value?.type === kind ? value.id : undefined} change={v => say(v ? { type: kind, id: v } : undefined)} />}
  </div>;
}

// ------------------------------------------------------------------ values with a type

/** One value of a type of the model: see attrTypes in internal/authz/model.go. */
export function Typed({ type, value, change, id, label }: { type: string; value: unknown; change: (v: unknown) => void; id?: string; label?: string }) {
  switch (type.replace(/\?$/, '')) {
    case 'bool': return <select id={id} aria-label={label} value={value === undefined ? '' : String(value)} onChange={ev => change(ev.target.value === '' ? undefined : ev.target.value === 'true')}><option value="">{tr`Not set`}</option><option value="true">{tr`Yes`}</option><option value="false">{tr`No`}</option></select>;
    case 'long': return <input id={id} aria-label={label} type="number" step={1} value={value === undefined ? '' : String(value)} onChange={ev => change(ev.target.value === '' ? undefined : Number(ev.target.value))} />;
    case 'set<string>': return <input id={id} aria-label={label} placeholder={tr`one, two, three`} defaultValue={Array.isArray(value) ? value.join(', ') : ''} onChange={ev => { const l = ev.target.value.split(',').map(s => s.trim()).filter(Boolean); change(l.length ? l : undefined); }} />;
    case 'decimal': return <input id={id} aria-label={label} type="number" step="0.0001" value={value === undefined ? '' : String(value)} onChange={ev => change(ev.target.value || undefined)} />;
    case 'datetime': return <input id={id} aria-label={label} type="datetime-local" defaultValue={typeof value === 'string' && value ? local(value) : ''} onChange={ev => change(ev.target.value ? new Date(ev.target.value).toISOString() : undefined)} />;
    case 'user': return <Select id={id ?? ''} name="" label={label} from={people()} value={typeof value === 'string' ? value : undefined} change={change} />;
    default: return <input id={id} aria-label={label} value={value === undefined ? '' : String(value)} onChange={ev => change(ev.target.value || undefined)} />;
  }
}
/** The attributes that a model knows, each with a field that fits. The form gets an object, without those not set. */
export function Attributes({ name, of, value }: { name: string; of: Record<string, string>; value?: Record<string, unknown> }) {
  const [now, set] = useState<Record<string, unknown>>(value ?? {}), id = useId();
  return <><Value name={name} value={Object.fromEntries(Object.entries(now).filter(([k, v]) => v !== undefined && k in of))} />
    <div className="cols">{Object.entries(of).map(([k, type]) => <div className="field" key={k}><label htmlFor={id + k}>{plain(k)}</label><Typed id={id + k} type={type} value={now[k]} change={v => set(old => ({ ...old, [k]: v }))} /></div>)}</div></>;
}

let lines = 0; // so that a line keeps its fields when one above it goes
type Pair = { n: number; key: string; kind: string; value: unknown };
const forms: Record<string, string> = { string: tr`Text`, long: tr`Number`, bool: tr`Yes or no`, decimal: tr`Number with decimals`, datetime: tr`Date and time`, 'set<string>': tr`Several texts`, other: tr`Structured data` };
/** The kind of value that a model asks for. What has no field of its own is text. */
const kindOf = (t?: string) => { const k = t?.replace('?', ''); return k && (k in forms ? k : 'string'); };
const formOf = (v: unknown) => typeof v === 'boolean' ? 'bool' : typeof v === 'number' ? 'long' : typeof v === 'string' ? 'string' : Array.isArray(v) && v.every(x => typeof x === 'string') ? 'set<string>' : 'other';
/** Free facts about somebody: a name and a value of the right kind. */
export function Facets({ name, value, known }: { name: string; value?: Record<string, unknown>; /** names with their types, from the models */ known?: Record<string, string> }) {
  const [rows, set] = useState<Pair[]>(() => Object.entries(value ?? {}).map(([key, v]) => ({ n: ++lines, key, kind: typeof v === 'string' && kindOf(known?.[key]) || formOf(v), value: v }))), id = useId();
  const put = (i: number, x: Partial<Pair>) => set(rows.map((r, j) => j === i ? { ...r, ...x } : r)), keys = rows.map(r => r.key.trim());
  const problem = rows.some(r => r.key.trim() && r.value === undefined) ? tr`An attribute has no value.` : new Set(keys).size < keys.length ? tr`An attribute is there twice.` : rows.some(r => r.kind === 'other' && r.value instanceof Error) ? tr`Structured data cannot be read: it has to be JSON.` : undefined;
  return <><Value name={name} problem={problem} value={Object.fromEntries(rows.filter(r => r.key.trim()).map(r => [r.key.trim(), r.value]))} />
    <datalist id={id}>{Object.keys(known ?? {}).map(k => <option key={k} value={k} />)}</datalist>
    <div className="pairs">{rows.map((r, i) => <div key={r.n} className="pair"><input aria-label={tr`Name of the attribute`} placeholder="department" list={id} value={r.key} onChange={ev => { const key = ev.target.value, t = kindOf(known?.[key]); put(i, { key, ...(t && t !== r.kind && { kind: t, value: undefined }) }); }} />
      <select aria-label={tr`Kind of value`} value={r.kind} onChange={ev => put(i, { kind: ev.target.value, value: undefined })}>{Object.entries(forms).filter(([k]) => k !== 'other' || r.kind === 'other').map(([k, t]) => <option key={k} value={k}>{t}</option>)}</select>
      {r.kind === 'other' ? <textarea aria-label={tr`Value`} className="code-text" rows={3} defaultValue={JSON.stringify(r.value, null, 2)} onChange={ev => { let v: unknown; try { v = JSON.parse(ev.target.value); } catch (x) { v = x; } put(i, { value: v }); }} /> : <Typed key={r.kind} label={tr`Value`} type={r.kind} value={r.value} change={v => put(i, { value: v })} />}
      <button type="button" className="quiet" aria-label={tr`Remove ${r.key || tr`the attribute`}`} onClick={() => set(rows.filter((_, j) => j !== i))}><Icon name="no" /></button></div>)}
      <button type="button" onClick={() => set([...rows, { n: ++lines, key: '', kind: 'string', value: undefined }])}>{tr`Add attribute`}</button></div></>;
}

/** Pairs of a text and something chosen or typed, such as a provider's group and one of here. */
export function Pairs({ name, value, from, left, right, add }: { name: string; value?: Record<string, string>; from?: Source; left: string; right: string; add: string }) {
  const [rows, set] = useState<[string, string, number][]>(() => Object.entries(value ?? {}).map(([a, b]) => [a, b, ++lines])), put = (i: number, r: [string, string, number]) => set(rows.map((x, j) => j === i ? r : x));
  return <><Value name={name} value={Object.fromEntries(rows.filter(r => r[0].trim() && r[1]).map(([a, b]) => [a.trim(), b]))} problem={rows.some(r => r[0].trim() && !r[1]) ? tr`A line is not complete.` : undefined} />
    <div className="pairs">{rows.map((r, i) => <div key={r[2]} className="pair two"><input aria-label={left} placeholder={left} value={r[0]} onChange={ev => put(i, [ev.target.value, r[1], r[2]])} />
      {from ? <Select id="" name="" label={right} from={from} value={r[1]} change={v => put(i, [r[0], v ?? '', r[2]])} /> : <input aria-label={right} placeholder={right} value={r[1]} onChange={ev => put(i, [r[0], ev.target.value, r[2]])} />}
      <button type="button" className="quiet" aria-label={tr`Remove the line`} onClick={() => set(rows.filter((_, j) => j !== i))}><Icon name="no" /></button></div>)}
      <button type="button" onClick={() => set([...rows, ['', '', ++lines]])}>{add}</button></div></>;
}
