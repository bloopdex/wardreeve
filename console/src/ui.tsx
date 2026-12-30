// The parts pages are made of: actions, dialogs, forms, tables, and the words for states.
import { Component, Fragment, useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { Problem, Store, at, busy, canAll, get, me, p, refresh, signIn, technical, tenant, unsaved, useData, words, wrong, type Loaded, type Paged } from './lib';
import { Icon, type IconName } from './icons';
import { Select, type Common, type Source } from './select';

// ------------------------------------------------------------------ messages and actions

const toasts = new Store<{ id: number; text: string; bad?: boolean }[]>([]);
let ids = 0;
export function toast(text: string, bad?: boolean) {
  const id = ++ids;
  toasts.set([...toasts.now.slice(-2), { id, text, bad }]);
  setTimeout(() => toasts.set(toasts.now.filter(x => x.id !== id)), bad ? 12000 : 5000);
}
export const Toasts = () => <div id="toast" role="status" aria-live="polite">{toasts.use().map(x => <p key={x.id} className={x.bad ? 'error' : 'notice'}>{x.text}</p>)}</div>;

/** Runs what a button does, and says what went wrong. */
export async function attempt<T>(fn: () => T | Promise<T>, done?: string): Promise<T | true | undefined> {
  try {
    const v = await fn();
    if (done) toast(done);
    return v ?? true;
  } catch (x) {
    if (x instanceof Problem && x.code === 'step_up_required') await stepUp(x);
    else toast((x as Error).message, true);
    if (!(x instanceof Problem)) console.error(x);
    return undefined;
  }
}
/** attempt, and load the page again. */
export const act = async (fn: () => unknown, done?: string) => { if (await attempt(fn, done)) refresh(); };

export const stepUp = (x: { message: string; required?: unknown[] }) => ask({
  title: 'Confirm that it is you', text: x.message + ' You come back to this page afterwards.', submit: 'Sign in again',
  run: () => { signIn(x.required?.length ? 2 : 0); return new Promise(() => {}); },
});

// ------------------------------------------------------------------ forms

type Option = string | number | { value: string | number; label: ReactNode };
export type Field = {
  name: string; label: string; help?: ReactNode; required?: boolean; value?: any; placeholder?: string; autocomplete?: string; max?: number;
  min?: number; rows?: number; options?: Option[]; /** What an empty JSON field means. */ empty?: any; change?: (v: any) => void;
  /** With pick: what there is to choose from, and whether several can be. */ from?: Source; many?: boolean;
  /** With own: a field of its own that writes its value with <Value>. With parts it has several inputs, and the label is for all. */ view?: (c: Common) => ReactNode; parts?: boolean;
  /** text (default), lines (a list, one per line), checks (several of options), when (a date and time), pick (something by its name) … */
  type?: 'text' | 'email' | 'url' | 'password' | 'number' | 'textarea' | 'code' | 'lines' | 'json' | 'select' | 'check' | 'checks' | 'when' | 'pick' | 'own';
};
type Maybe<T> = T | false | null | undefined | '' | 0;
const val = (o: Option) => typeof o === 'object' ? o.value : o;
const lab = (o: Option) => typeof o === 'object' ? o.label : o;
const local = (d: string | Date) => { const t = new Date(d); return new Date(t.getTime() - t.getTimezoneOffset() * 60000).toISOString().slice(0, 16); };

function FieldView({ f }: { f: Field }) {
  const id = useId(), help = f.help && <p className="small" id={id + 'h'}>{f.help}</p>;
  const common = { id, name: f.name, required: f.required, 'aria-describedby': help ? id + 'h' : undefined, placeholder: f.placeholder, autoComplete: f.autocomplete ?? 'off', maxLength: f.max, spellCheck: f.type ? false : undefined };
  if (f.type === 'check') return <div className="field"><label className="check" htmlFor={id}><input id={id} name={f.name} type="checkbox" defaultChecked={!!f.value} aria-describedby={common['aria-describedby']} />{f.label}</label>{help}</div>;
  if (f.type === 'checks') return <fieldset name={f.name} aria-describedby={common['aria-describedby']}><legend>{f.label}</legend>{help}
    {f.options!.map(o => <label key={val(o)} className="check"><input type="checkbox" value={val(o)} defaultChecked={(f.value ?? []).includes(val(o))} /><span>{lab(o)}</span></label>)}</fieldset>;
    if (f.type === 'own' && f.parts) return <fieldset aria-describedby={common['aria-describedby']}><legend>{f.label}</legend>{help}{f.view!(common)}</fieldset>;
  let input;
  switch (f.type) {
    case 'select':
      input = <select {...common} defaultValue={f.value ?? undefined} onChange={ev => f.change?.(ev.target.value)}>{f.options!.map(o => <option key={val(o)} value={val(o)}>{lab(o)}</option>)}</select>;
      break;
    case 'textarea': case 'code': case 'json': case 'lines':
      input = <textarea {...common} rows={f.rows ?? (f.type === 'lines' ? 3 : 6)} className={f.type === 'textarea' ? undefined : 'code-text'}
        defaultValue={f.type === 'json' ? (f.value === undefined ? '' : JSON.stringify(f.value, null, 2)) : f.type === 'lines' ? (f.value ?? []).join('\n') : f.value ?? ''} />;
      break;
    case 'number': input = <input {...common} type="number" min={f.min ?? 0} defaultValue={f.value ?? ''} />; break;
    case 'when': input = <input {...common} type="datetime-local" defaultValue={f.value ? local(f.value) : ''} />; break;
    case 'pick': input = <Select {...common} from={f.from!} many={f.many} value={f.value} change={f.change} />; break;
    case 'own': input = f.view!(common); break;
    default: input = <input {...common} type={f.type ?? 'text'} defaultValue={f.value ?? ''} />;
  }
  return <div className="field"><label htmlFor={id} className={f.required ? 'required' : undefined}>{f.label}</label>{input}{help}</div>;
}

/** Reads what has been typed into the fields inside root. */
export async function read(root: HTMLElement, list: Maybe<Field>[]): Promise<Record<string, any>> {
  const out: Record<string, any> = {};
  for (const f of list) if (f) {
    const e = root.querySelector<HTMLInputElement>(`[name="${CSS.escape(f.name)}"]`)!;
    switch (f.type) {
      case 'check': out[f.name] = e.checked; break;
      case 'checks': out[f.name] = [...e.querySelectorAll('input')].filter(x => x.checked).map(x => x.value); break;
      case 'lines': out[f.name] = e.value.split('\n').map(s => s.trim()).filter(Boolean); break;
      case 'number': out[f.name] = e.value === '' ? 0 : Number(e.value); break;
      case 'when': out[f.name] = e.value ? new Date(e.value).toISOString() : undefined; break;
      case 'json':
        try { out[f.name] = e.value.trim() ? JSON.parse(e.value) : f.empty; } catch (x) { throw wrong(f.label + ' is not JSON: ' + (x as Error).message); }
        break;
      case 'pick': case 'own':
        if (e.dataset.problem) throw wrong(e.dataset.problem);
        out[f.name] = e.value ? JSON.parse(e.value) : f.many ? [] : undefined;
        break;
      case 'password': case 'textarea': case 'code': case 'select': out[f.name] = e.value; break;
      default: out[f.name] = e.value.trim();
    }
  }
  return out;
}
export const Fields = ({ list }: { list: Maybe<Field>[] }) => <>{list.map(f => f ? <FieldView key={f.name} f={f} /> : null)}</>;

/** A form on a page, in contrast to one in a dialog. */
export function Form({ list, advanced = [], label = 'More to say', submit, run, cols, children, disabled }: { list: Maybe<Field>[]; /** Fields that are folded away, under a label. */ advanced?: Maybe<Field>[]; label?: string; submit?: string; run: (v: Record<string, any>) => unknown; cols?: boolean; children?: ReactNode; disabled?: boolean }) {
  const [waiting, wait] = useState(false);
  return <form onSubmit={async ev => {
    ev.preventDefault();
    const root = ev.currentTarget;
    wait(true);
    await attempt(async () => run(await read(root, [...list, ...advanced])));
    wait(false);
  }}><fieldset className="plain" disabled={disabled}><div className={cols ? 'cols' : undefined}><Fields list={list} /></div>{advanced.some(Boolean) && <More label={label}><Fields list={advanced} /></More>}{children}
    {submit && <button className="primary" disabled={waiting}>{submit}</button>}</fieldset></form>;
}

/** While dirty, asks before the page or the window is left. The answer can be told that all is saved. */
export function useUnsaved(dirty: boolean, text: string) {
  const now = useRef(dirty);
  now.current = dirty;
  useEffect(() => {
    const warn = (ev: BeforeUnloadEvent) => { if (now.current) ev.preventDefault(); };
    addEventListener('beforeunload', warn);
    unsaved.ask = async () => !now.current || sure('Leave without saving?', text, 'Leave', () => { now.current = false; });
    return () => { removeEventListener('beforeunload', warn); delete unsaved.ask; };
  }, []);
  return now;
}

export type Step = { title: string; note?: ReactNode; form?: Maybe<Field>[]; /** Rarely needed, and folded away. */ advanced?: Maybe<Field>[]; body?: ReactNode; /** Runs before the next step, and throws what is wrong. */ check?: (v: Record<string, any>) => unknown };
/** Something made in steps. What was entered is kept when one goes back, and nothing is saved before the last. */
export function Wizard({ start, steps, submit, run, text, begun }: { start: Record<string, any>; steps: (draft: Record<string, any>) => Step[]; submit: string; run: (draft: Record<string, any>) => Promise<unknown>; /** What is lost by leaving. */ text: string; /** All steps can be opened at once, because it exists already. */ begun?: boolean }) {
  const [draft, keep] = useState(start), [n, go] = useState(0), [far, reach] = useState(begun ? 99 : 0), [problem, complain] = useState(''), [waiting, wait] = useState(false), [touched, touch] = useState(false);
  const root = useRef<HTMLFormElement>(null), title = useRef<HTMLHeadingElement>(null), first = useRef(true), id = useId(), saved = useUnsaved(touched, text);
  const all = steps(draft), step = all[n]!, last = n === all.length - 1;
  useEffect(() => { if (first.current) first.current = false; else title.current?.focus(); }, [n]);
  const fields = [...step.form ?? [], ...step.advanced ?? []];
  const move = async (to: number) => {
    let d = draft;
    if (to > n || begun) { // further only with what is right here
      wait(true);
      try {
        d = { ...draft, ...await read(root.current!, fields) };
        await step.check?.(d);
        if (to >= all.length) { await run(d); saved.current = false; touch(false); return true; }
      } catch (x) {
        if (x instanceof Problem && x.code === 'step_up_required') await stepUp(x);
        else complain((x as Error).message);
        if (!(x instanceof Problem)) console.error(x);
        title.current?.scrollIntoView({ block: 'center' });
        return false;
      } finally { wait(false); }
    } else try { d = { ...draft, ...await read(root.current!, fields) }; } catch { /* half filled in: it stays as it was */ }
    complain('');
    touch(true);
    keep(d);
    go(to);
    reach(Math.max(far, to));
    return true;
  };
  // Whoever signed in long ago has to confirm it when saving, which leaves the page: better before than after.
  const late = !n && !touched && Date.now() - Date.parse(me().session?.auth_time ?? '') > 45 * 60e3;
  return <form ref={root} className="wizard" onInput={() => { touch(true); complain(''); }} onSubmit={ev => { ev.preventDefault(); move(n + 1); }}>
    <nav aria-label="Steps"><ol className="stages">{all.map((x, i) => <li key={x.title} className={i < n ? 'past' : undefined} aria-current={i === n ? 'step' : undefined}>{i !== n && i <= far ? <button type="button" className="link" onClick={() => move(i)}>{x.title}</button> : x.title}</li>)}</ol></nav>
    {late && <p className="warning">You signed in a while ago, and saving this will ask you to confirm that it is you. Do it now, so that nothing you enter is lost. <Button onClick={() => signIn(0)}>Confirm now</Button></p>}
    <section className="panel" aria-labelledby={id}><h2 id={id} ref={title} tabIndex={-1}><span className="sr">{'Step ' + (n + 1) + ' of ' + all.length + ': '}</span>{step.title}</h2>{step.note && <p className="small">{step.note}</p>}
      {problem && <p className="error" role="alert">{problem}</p>}
      <div key={n}>{step.body}<Fields list={step.form ?? []} />{step.advanced?.some(Boolean) && <More label="Advanced"><Fields list={step.advanced} /></More>}</div></section>
    <div className="row">{n > 0 && <button type="button" onClick={() => move(n - 1)}>Back</button>}{begun && !last && <button type="button" disabled={waiting} onClick={() => move(all.length)}>{submit}</button>}<button className="primary" disabled={waiting}>{last ? submit : 'Next'}</button></div>
  </form>;
}

// ------------------------------------------------------------------ dialogs

type Dialog = { title: string; /** Said when it succeeded. */ done?: string; text?: ReactNode; body?: ReactNode; form?: Maybe<Field>[]; submit?: string; danger?: boolean; wide?: boolean; run?: (v: Record<string, any>) => unknown };
const dialogs = new Store<(Omit<Dialog, 'done'> & { id: number; end: (v: any) => void })[]>([]);

/**
 * Shows a dialog with text and fields. run gets the values; when it succeeds the dialog closes and
 * its result is returned, otherwise the reason is shown inside. Closing it returns undefined.
 */
export const ask = <T = any,>({ done: said, ...d }: Dialog) => new Promise<T | undefined>(done => dialogs.set([...dialogs.now, { ...d, id: ++ids, end: v => { if (v !== undefined && said) toast(said); done(v); } }]));
/** ask, and load the page again if it was done. */
export const askThen = async (d: Dialog) => { if (await ask(d)) refresh(); };
/** Asks before something that cannot be undone, and does it. */
export const sure = (title: string, text: ReactNode, submit: string, run: () => unknown, done?: string) => ask({ title, text, submit, danger: true, run, done });
export const sureThen = async (title: string, text: ReactNode, submit: string, run: () => unknown, done?: string) => { if (await sure(title, text, submit, run, done)) refresh(); };

/** Shows a secret that is not shown again. */
export const reveal = (title: string, text: string, secret: string | string[]) => ask({ title, text, submit: 'Close', body: <Copyable text={Array.isArray(secret) ? secret.join('\n') : secret} /> });

export const Dialogs = () => <>{dialogs.use().map(d => <DialogView key={d.id} d={d} />)}</>;

function DialogView({ d }: { d: (typeof dialogs.now)[number] }) {
  const box = useRef<HTMLDialogElement>(null), result = useRef<unknown>(undefined), id = useId();
  const [problem, complain] = useState(''), [waiting, wait] = useState(false);
  const submit = d.submit ?? 'Save';
  useEffect(() => {
    box.current!.showModal();
    box.current!.querySelector<HTMLElement>('input:not([type=hidden]),select,textarea')?.focus();
  }, []);
  const closed = () => { dialogs.set(dialogs.now.filter(x => x.id !== d.id)); d.end(result.current); };
  return <dialog ref={box} aria-labelledby={id} className={d.wide ? 'wide-dialog' : undefined} onClose={closed}>
    <form onSubmit={async ev => {
      ev.preventDefault();
      const root = ev.currentTarget;
      wait(true);
      complain('');
      try {
        result.current = await d.run?.(await read(root, d.form ?? [])) ?? true;
        box.current?.close();
      } catch (x) {
        if (x instanceof Problem && x.code === 'step_up_required') { box.current?.close(); await stepUp(x); return; }
        complain((x as Error).message);
        if (!(x instanceof Problem)) console.error(x);
        root.scrollTo?.(0, 0);
      } finally { wait(false); }
    }}>
      <h2 id={id}>{d.title}</h2>
      {d.text && <p>{d.text}</p>}
      {problem && <p className="error" role="alert">{problem}</p>}
      {d.body}
      <Fields list={d.form ?? []} />
      <div className="answer">
        {submit !== 'Close' && <button type="button" onClick={() => box.current!.close()}>Cancel</button>}
        <button className={d.danger ? 'danger solid' : 'primary'} disabled={waiting}>{submit}</button>
      </div>
    </form>
  </dialog>;
}

// ------------------------------------------------------------------ states

/** What stands on a page until its data is there, or why it is not. Null when it is. */
export function Wait({ on }: { on: Loaded<unknown> }) {
  if (on.error) return <Failure error={on.error} />;
  return <div className="skeleton" role="status"><span className="sr">Loading …</span><i /><i /><i /></div>;
}
export function Failure({ error }: { error: Error }) {
  const level = error instanceof Problem && error.code === 'step_up_required';
  if (error instanceof Problem && error.status === 401) return null; // on the way to the sign-in pages
  return <Panel><h2>This did not work</h2><p className="error" role="alert">{error.message}</p>{level ? <Button tone="primary" onClick={() => signIn(2)}>Sign in again</Button> : <Button tone="primary" onClick={refresh}>Try again</Button>}</Panel>;
}
/** Loads something and shows it, with the states before and instead. */
export function Load<T>({ of, on = [], children }: { of: () => Promise<T>; on?: unknown[]; children: (v: T) => ReactNode }) {
  const q = useData(of, ...on);
  return q.data === undefined ? <Wait on={q} /> : <>{children(q.data)}</>;
}
/** Keeps a fault in one page from emptying the whole window. */
export class Guard extends Component<{ children: ReactNode }, { error?: Error }> {
  state: { error?: Error } = {};
  static getDerivedStateFromError(error: Error) { return { error }; }
  render() { return this.state.error ? <><h1>Something is wrong with this page</h1><p className="error" role="alert">{this.state.error.message}</p><Button onClick={() => location.reload()}>Load it again</Button></> : this.props.children; }
}

const short = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
export const When = ({ at: s, none = 'never' }: { at?: string | null; none?: string }) => s ? <time dateTime={s} title={s}>{short.format(new Date(s))}</time> : <span className="small">{none}</span>;
const relative = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
export function Ago({ at: s }: { at?: string | null }) {
  if (!s) return <span className="small">never</span>;
  const sec = (new Date(s).getTime() - Date.now()) / 1000, abs = Math.abs(sec);
  const [n, unit] = abs < 60 ? [sec, 'second'] : abs < 3600 ? [sec / 60, 'minute'] : abs < 86400 ? [sec / 3600, 'hour'] : [sec / 86400, 'day'];
  return <time dateTime={s} title={short.format(new Date(s))}>{relative.format(Math.round(n as number), unit as 'day')}</time>;
}
export const number = new Intl.NumberFormat();
export const bytes = (n: number) => { for (const u of ['bytes', 'kB', 'MB', 'GB']) { if (n < 1000 || u === 'GB') return (n < 10 && u !== 'bytes' ? n.toFixed(1) : Math.round(n)) + ' ' + u; n /= 1000; } };

type Tone = 'good' | 'bad' | 'warn' | undefined;
const tones: Record<string, Tone> = { active: 'good', approved: 'good', allow: 'good', published: 'good', success: 'good', ok: 'good', current: 'good', on: 'good', deny: 'bad', denied: 'bad', failure: 'bad', rejected: 'bad', refused: 'bad', suspended: 'bad', silent: 'bad', critical: 'bad', high: 'bad', invited: 'warn', pending: 'warn', review: 'warn', indeterminate: 'warn', warning: 'warn', behind: 'warn' };
export const tone = (s: string) => tones[s];
export const Tag = ({ children, tone }: { children: ReactNode; tone?: Tone }) => <span className={'tag ' + (tone ?? '')}>{children}</span>;
/** A state by its name, in its color. */
export const State = ({ of }: { of: string }) => <Tag tone={tone(of)}>{words(of)}</Tag>;
export const Tags = ({ of }: { of?: string[] | null }) => <>{of?.map(x => <Tag key={x}>{x}</Tag>)}</>;

// ------------------------------------------------------------------ parts of pages

export const Button = ({ children, onClick, tone, disabled, title }: { children: ReactNode; onClick: () => unknown; tone?: 'primary' | 'danger' | 'link' | 'quiet'; disabled?: boolean; title?: string }) => {
  const [waiting, wait] = useState(false), there = useRef(true);
  useEffect(() => { there.current = true; return () => { there.current = false; }; }, []);
  return <button type="button" title={title} className={tone} disabled={disabled || waiting} onClick={async () => {
    wait(true);
    try { await onClick(); } finally { if (there.current) wait(false); }
  }}>{children}</button>;
};
export const Link = ({ to, children }: { to: (string | number)[]; children: ReactNode }) => <a href={at(...to)}>{children}</a>;
export const Out = ({ href, children }: { href: string; children: ReactNode }) => <a href={href} target="_blank" rel="noreferrer">{children}</a>;
export const docs = 'https://github.com/bloopdex/wardreeve/blob/main/docs/';

/** The title of a page, what it is for, and what one can do on it. */
export function Head({ title, name, lead, children, up }: { title: ReactNode; /** For the window, if title is not text. */ name?: string; lead?: ReactNode; children?: ReactNode; up?: [string, ...(string | number)[]] | [string, ...(string | number)[]][] }) {
  const plain = name ?? (typeof title === 'string' ? title : '');
  useEffect(() => { document.title = plain + ' – ' + tenant; }, [plain]);
  const above = (Array.isArray(up?.[0]) ? up : up ? [up] : []) as [string, ...(string | number)[]][];
  return <header className="head">{above.length > 0 && <nav className="up" aria-label="Breadcrumb"><ol>{above.map(x => <li key={x[0]}><a href={at(...x.slice(1))}>{x[0]}</a></li>)}<li aria-current="page">{plain || '…'}</li></ol></nav>}<div className="title"><h1>{title}</h1><div className="row">{children}</div></div>{lead && <p className="lead">{lead}</p>}</header>;
}
export const Panel = ({ title, note, children, actions }: { title?: ReactNode; note?: ReactNode; children?: ReactNode; actions?: ReactNode }) => <section className="panel">{title && <div className="title"><h2>{title}</h2>{actions && <div className="row">{actions}</div>}</div>}{note && <p className="small">{note}</p>}{children}</section>;
export const Row = ({ children }: { children: ReactNode }) => <div className="row">{children}</div>;
/** What there is instead of a list, and how to begin. */
export const Empty = ({ children, action }: { children: ReactNode; action?: ReactNode }) => <div className="empty"><p>{children}</p>{action}</div>;
export const Tabs = ({ list, now }: { list: Maybe<[string, ...(string | number)[]]>[]; now: string }) => <nav className="tabs" aria-label="Parts">{list.map(x => x && <a key={x[0]} href={at(...x.slice(1))} aria-current={x.at(-1) === now ? 'page' : undefined}>{x[0]}</a>)}</nav>;
export const Facts = ({ list }: { list: Maybe<[string, ReactNode]>[] }) => <dl>{list.map(x => x && <Fragment key={x[0]}><dt>{x[0]}</dt><dd>{x[1] === undefined || x[1] === null || x[1] === '' || x[1] === false ? '–' : x[1]}</dd></Fragment>)}</dl>;
/** Raw data and identifiers. They are there for developers who switched them on, under Developers. */
export function Technical({ of, children, label = 'Technical details' }: { of?: Record<string, unknown>; children?: ReactNode; label?: string }) {
  return technical.use() ? <details className="technical"><summary>{label}</summary>{of && <Facts list={Object.entries(of).filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => [k, typeof v === 'string' || typeof v === 'number' ? <code>{v}</code> : <Json of={v} />])} />}{children}</details> : null;
}
export const Json = ({ of }: { of: unknown }) => <pre tabIndex={0}>{JSON.stringify(of, null, 2)}</pre>;
export const More = ({ label, children, open }: { label: ReactNode; children: ReactNode; open?: boolean }) => <details open={open}><summary>{label}</summary>{children}</details>;

/** Text to take along, such as an ID or an example. */
export function Copyable({ text, label }: { text: string; label?: string }) {
  const box = useRef<HTMLPreElement>(null), [done, set] = useState(false);
  return <div className="copyable"><pre ref={box} tabIndex={0} aria-label={label}>{text}</pre><button type="button" className="quiet" onClick={async () => {
    try { await navigator.clipboard.writeText(text); set(true); setTimeout(() => set(false), 2000); } catch { getSelection()?.selectAllChildren(box.current!); }
  }}><Icon name={done ? 'ok' : 'copy'} />{done ? 'Copied' : 'Copy'}</button></div>;
}

export type Col<T> = [heading: string, cell: (r: T) => ReactNode, /** With it the table can be sorted by this column. */ order?: (r: T) => string | number];
export type Bulk<T> = { name: string; danger?: boolean; run: (rows: T[]) => unknown };
type TableProps<T> = { /** What can be done with several rows at once. */ bulk?: Maybe<Bulk<T>>[]; cols: Maybe<Col<T>>[]; rows: T[]; name: string; none?: ReactNode; /** What a row is found by; with it long lists get a filter. */ text?: (r: T) => string; more?: ReactNode };
export function Table<T>({ cols, rows, name, none = 'Nothing here yet.', text, more, bulk }: TableProps<T>) {
  const [q, set] = useState(''), [by, sort] = useState<{ col: number; down: boolean } | null>(null), [ticked, tick] = useState<T[]>([]);
  if (!rows.length) return <Empty>{none}</Empty>;
  const list = cols.filter(Boolean) as Col<T>[], shown = q && text ? rows.filter(r => text(r).toLowerCase().includes(q.toLowerCase())) : [...rows], key = by && list[by.col]?.[2];
  if (key) shown.sort((a, b) => { const x = key(a), y = key(b); return (typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true })) * (by.down ? -1 : 1); });
  const actions = bulk?.filter(Boolean) as Bulk<T>[] | undefined, chosen = ticked.filter(r => rows.includes(r)), whole = shown.length > 0 && shown.every(r => chosen.includes(r));
  return <>{actions && actions.length > 0 && chosen.length > 0 && <div className="row bulk" role="group" aria-label="With those chosen"><strong>{chosen.length} chosen</strong>{actions.map(b => <Button key={b.name} tone={b.danger ? 'danger' : undefined} onClick={async () => { await b.run(chosen); tick([]); }}>{b.name}</Button>)}<Button tone="quiet" onClick={() => tick([])}>None</Button></div>}
    {text && rows.length > 8 && <input type="search" className="filter" aria-label={'Filter ' + name.toLowerCase()} placeholder="Filter" value={q} onChange={ev => set(ev.target.value)} />}
    <div className="scroll" tabIndex={0} role="region" aria-label={name}><table><thead><tr>{actions && actions.length > 0 && <th className="tick" scope="col"><input type="checkbox" aria-label="Choose all" checked={whole} onChange={() => tick(whole ? [] : shown)} /></th>}{list.map(([t, , order], i) => <th key={i} scope="col" aria-sort={by?.col === i ? by.down ? 'descending' : 'ascending' : undefined}>{order ? <button type="button" className="sort" onClick={() => sort(by?.col === i ? by.down ? null : { col: i, down: true } : { col: i, down: false })}>{t}</button> : t || <span className="sr">More</span>}</th>)}</tr></thead>
      <tbody>{shown.map((r, i) => <tr key={(r as any).id ?? i}>{actions && actions.length > 0 && <td className="tick"><input type="checkbox" aria-label={'Choose ' + (text?.(r) ?? 'line ' + (i + 1))} checked={chosen.includes(r)} onChange={ev => tick(ev.target.checked ? [...chosen, r] : chosen.filter(x => x !== r))} /></td>}{list.map(([, cell], j) => <td key={j}>{cell(r)}</td>)}</tr>)}</tbody></table>{!shown.length && <p className="empty">Nothing matches.</p>}</div>{more}</>;
}

/** A table that loads further rows on demand. */
/** The cols may need what came with the rows, such as names. */
export function Pages<T, P extends Paged<T> = Paged<T>>({ path, query, cols, ...table }: Omit<TableProps<T>, 'rows' | 'more' | 'cols'> & { path: string; query?: Record<string, any>; cols: Maybe<Col<T>>[] | ((pages: P[]) => Maybe<Col<T>>[]) }) {
  const [more, set] = useState<{ key: string; pages: P[] }>({ key: '', pages: [] });
  const first = useData(() => get<P>(path, query).then(v => { set({ key: '', pages: [] }); return v; }), path, query);
  if (!first.data) return <Wait on={first} />;
  const key = JSON.stringify([path, query]), pages = [first.data, ...(more.key === key ? more.pages : [])], next = pages.at(-1)!.next;
  return <Table {...table} cols={typeof cols === 'function' ? cols(pages) : cols} rows={pages.flatMap(x => x.items)} more={next && <Button onClick={() => attempt(async () => {
    const r = await get<P>(path, { ...query, after: next });
    set({ key, pages: [...pages.slice(1), r] });
  })}>Show more</Button>} />;
}

/** A search field that writes into the address, so that going back works. */
export function Search({ label, value, to }: { label: string; value?: string; to: string[] }) {
  return <form className="row search" role="search" onSubmit={ev => { ev.preventDefault(); location.hash = at(...to, ev.currentTarget.querySelector('input')!.value.trim()); }}><input key={value} type="search" aria-label={label} placeholder={label} defaultValue={value ?? ''} maxLength={200} /><button>Search</button></form>;
}

/** The one number a tile is about, and where to read on. */
export const Tile = ({ label, value, note, to, icon }: { label: string; value: ReactNode; note?: ReactNode; to?: string[]; icon?: IconName }) => {
  const inner = <><span className="label">{icon && <Icon name={icon} />}{label}</span><strong>{value}</strong>{note && <span className="small">{note}</span>}</>;
  return to ? <a className="tile" href={at(...to)}>{inner}</a> : <div className="tile">{inner}</div>;
};

export { busy, canAll, p };
