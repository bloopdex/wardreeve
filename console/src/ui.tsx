// The parts pages are made of: actions, menus, dialogs, forms, tables, and the words for states.
// docs/design/README.md says when which is used.
import { Component, Fragment, createContext, useContext, useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode, type RefObject } from 'react';
import { Problem, Store, at, busy, canAll, get, lower, me, p, plain, refresh, signIn, technical, tenant, unsaved, useData, wrong, type Loaded, type Paged, local } from './lib';
import { Icon, type IconName } from './icons';
import { Select, type Common, type Source } from './select';
import { locale, rtl, tr, trn } from './i18n.ts';

type Maybe<T> = T | false | null | undefined | '' | 0;
const real = <T,>(l?: Maybe<T>[]) => (l ?? []).filter(Boolean) as T[];

// ------------------------------------------------------------------ messages and actions

const toasts = new Store<{ id: number; text: string; bad?: boolean }[]>([]);
let ids = 0;
const drop = (id: number) => toasts.set(toasts.now.filter(x => x.id !== id));
export function toast(text: string, bad?: boolean) {
  const id = ++ids;
  toasts.set([...toasts.now.slice(-2), { id, text, bad }]);
  setTimeout(() => drop(id), bad ? 12000 : 5000);
}
export const Toasts = () => <div id="toast" role="status" aria-live="polite">{toasts.use().map(x => <div key={x.id} className={x.bad ? 'toast bad' : 'toast good'}><Icon name={x.bad ? 'alert' : 'ok'} /><p>{x.text}</p><button type="button" className="quiet icon-only" aria-label={tr`Dismiss`} onClick={() => drop(x.id)}><Icon name="no" /></button></div>)}</div>;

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
/** attempt, and load the page again: also after a failure, when a part may be done. */
export const act = async (fn: () => unknown, done?: string) => { await attempt(fn, done); refresh(); };

export const stepUp = (x: { message: string; required?: unknown[] }) => ask({
  title: tr`Confirm it’s you`, text: tr`${x.message} You return to this page afterwards.`, submit: tr`Sign in again`,
  run: () => { signIn(x.required?.length ? 2 : 0); return new Promise(() => {}); },
});

// ------------------------------------------------------------------ forms

type Option = string | number | { value: string | number; label: ReactNode };
export type Field = {
  name: string; label: string; help?: ReactNode; required?: boolean; value?: any; placeholder?: string; autocomplete?: string; max?: number;
  min?: number; rows?: number; options?: Option[]; /** What an empty JSON field means. */ empty?: any; change?: (v: any) => void; /** What stands after a number, such as “minutes”. */ unit?: string;
  /** With pick: what there is to choose from, and whether several can be. */ from?: Source; many?: boolean;
  /** With own: a field of its own that writes its value with <Value>. With parts it has several inputs, and the label is for all. */ view?: (c: Common) => ReactNode; parts?: boolean;
  /** text (default), lines (a list, one per line), checks (several of options), when (a date and time), pick (something by its name) … */
  type?: 'text' | 'email' | 'url' | 'password' | 'number' | 'textarea' | 'code' | 'lines' | 'json' | 'select' | 'check' | 'checks' | 'date' | 'when' | 'pick' | 'own';
};
const val = (o: Option) => typeof o === 'object' ? o.value : o;
const lab = (o: Option) => typeof o === 'object' ? o.label : o;

/** What is wrong with fields, by their name. It stands below each, and the first of them gets the focus. */
class Invalid extends Problem {
  fields: Record<string, string>;
  /** What could be read nevertheless, and what was typed where it is only text. */
  rest: Record<string, any>;
  constructor(fields: Record<string, string>, rest: Record<string, any>) { super(0, { detail: Object.values(fields)[0] }); this.fields = fields; this.rest = rest; }
}
const Wrongs = createContext<Record<string, string>>({});
/** The problems of a form: what is wrong with fields, and what is wrong with all of it. */
function useProblems() {
  const [fields, mark] = useState<Record<string, string>>({}), [problem, complain] = useState('');
  const clear = () => { complain(''); mark(old => Object.keys(old).length ? {} : old); };
  const tell = (x: unknown, form: HTMLElement) => {
    if (x instanceof Invalid) {
      mark(x.fields); complain('');
      const e = form.querySelector<HTMLElement>(`[name="${CSS.escape(Object.keys(x.fields)[0]!)}"]`);
      e?.closest('details')?.setAttribute('open', '');
      (e?.matches('[type=hidden], fieldset') ? (e.matches('fieldset') ? e : e.parentElement!).querySelector<HTMLElement>('input:not([type=hidden]),select,textarea,button') : e)?.focus();
    } else { mark({}); complain((x as Error).message); if (!(x instanceof Problem)) console.error(x); }
  };
  return { fields, problem, clear, tell };
}

function FieldView({ f }: { f: Field }) {
  const id = useId(), bad = useContext(Wrongs)[f.name], notes = [f.help && id + 'h', bad && id + 'e'].filter(Boolean).join(' ') || undefined;
  const help = f.help && <p className="small" id={id + 'h'}>{f.help}</p>, problem = bad && <p className="field-error" id={id + 'e'}>{bad}</p>;
  const common = { id, name: f.name, required: f.required, 'aria-describedby': notes, 'aria-invalid': bad ? true : undefined, placeholder: f.placeholder, autoComplete: f.autocomplete ?? 'off', maxLength: f.max, spellCheck: f.type ? false : undefined };
  if (f.type === 'check') return <div className="field toggle"><label className="check" htmlFor={id}><input id={id} name={f.name} type="checkbox" defaultChecked={!!f.value} aria-describedby={notes} />{f.label}</label>{help}</div>;
  if (f.type === 'checks') return <fieldset className="field" name={f.name} aria-describedby={notes}><legend>{f.label}</legend>{help}
    <div>{f.options!.map(o => <label key={val(o)} className="check"><input type="checkbox" value={val(o)} defaultChecked={(f.value ?? []).includes(val(o))} /><span>{lab(o)}</span></label>)}</div>{problem}</fieldset>;
  if (f.type === 'own' && f.parts) return <fieldset className="field" aria-describedby={notes}><legend>{f.label}</legend>{help}{f.view!(common)}{problem}</fieldset>;
  let input;
  switch (f.type) {
    case 'select':
      input = <select {...common} defaultValue={f.value ?? undefined} onChange={ev => f.change?.(ev.target.value)}>{f.options!.map(o => <option key={val(o)} value={val(o)}>{lab(o)}</option>)}</select>;
      break;
    case 'textarea': case 'code': case 'json': case 'lines':
      input = <textarea {...common} rows={f.rows ?? (f.type === 'lines' ? 3 : 6)} className={f.type === 'textarea' ? undefined : 'code-text'}
        defaultValue={f.type === 'json' ? (f.value === undefined ? '' : JSON.stringify(f.value, null, 2)) : f.type === 'lines' ? (f.value ?? []).join('\n') : f.value ?? ''} />;
      break;
    case 'number': input = <input {...common} type="number" min={f.min ?? 0} defaultValue={f.value || (f.value === 0 && !f.placeholder ? 0 : '')} />; break;
    case 'when': input = <input {...common} type="datetime-local" defaultValue={f.value ? local(f.value) : ''} />; break;
    case 'pick': input = <Select {...common} from={f.from!} many={f.many} value={f.value} change={f.change} />; break;
    case 'own': input = f.view!(common); break;
    default: input = <input {...common} type={f.type ?? 'text'} defaultValue={f.value ?? ''} />;
  }
  return <div className={'field' + (f.type === 'number' || f.type === 'when' || f.type === 'date' ? ' short' : '')}><label htmlFor={id} className={f.required ? 'required' : undefined}>{f.label}</label>{f.unit ? <div className="unit">{input}<span aria-hidden="true">{f.unit}</span></div> : input}{problem}{help}</div>;
}

const typed = [undefined, 'text', 'email', 'url', 'textarea', 'code'];
const needed = (f: Field) => tr`“${f.label.replace(/ \(optional\)$/, '')}” is required.`;
/** Reads what has been typed into the fields inside root. Throws what is wrong with all of them at once. */
export async function read(root: HTMLElement, list: Maybe<Field>[]): Promise<Record<string, any>> {
  const out: Record<string, any> = {}, bad: Record<string, string> = {};
  for (const f of list) if (f) {
    const e = root.querySelector<HTMLInputElement>(`[name="${CSS.escape(f.name)}"]`)!;
    if (f.type !== 'checks' && !e.validity.valid) { bad[f.name] = e.validity.valueMissing ? needed(f) : f.type === 'url' && e.validity.typeMismatch ? tr`Enter a complete address, such as https://example.com.` : e.validationMessage; if (typed.includes(f.type)) out[f.name] = e.value; continue; }
    switch (f.type) {
      case 'check': out[f.name] = e.checked; break;
      case 'checks': out[f.name] = [...e.querySelectorAll('input')].filter(x => x.checked).map(x => x.value); break;
      case 'lines': out[f.name] = e.value.split('\n').map(s => s.trim()).filter(Boolean); break;
      case 'number': out[f.name] = e.value === '' ? 0 : Number(e.value); break;
      case 'when': out[f.name] = e.value ? new Date(e.value).toISOString() : undefined; break;
      case 'json':
        try { out[f.name] = e.value.trim() ? JSON.parse(e.value) : f.empty; } catch (x) { bad[f.name] = tr`This is not valid JSON: ${(x as Error).message}`; }
        break;
      case 'pick': case 'own':
        if (e.dataset.problem) bad[f.name] = e.dataset.problem;
        else out[f.name] = e.value ? JSON.parse(e.value) : f.many ? [] : undefined;
        break;
      case 'password': case 'textarea': case 'code': case 'select': out[f.name] = e.value; break;
      default: out[f.name] = e.value.trim();
    }
    if (f.required && (typeof out[f.name] === 'string') && !out[f.name].trim()) bad[f.name] = needed(f); // only spaces
  }
  if (Object.keys(bad).length) throw new Invalid(bad, out);
  return out;
}
export const Fields = ({ list }: { list: Maybe<Field>[] }) => <>{list.map(f => f ? <FieldView key={f.name} f={f} /> : null)}</>;
const Submit = ({ waiting, danger, children }: { waiting: boolean; danger?: boolean; children: ReactNode }) => <button className={danger ? 'danger solid' : 'primary'} disabled={waiting} data-waiting={waiting || undefined}>{children}</button>;

/** A form on a page, in contrast to one in a dialog. */
export function Form({ list, advanced = [], label = tr`More options`, submit, run, children, bar, below = [] }: { list: Maybe<Field>[]; /** Fields that are folded away, under a label. */ advanced?: Maybe<Field>[]; label?: string; submit: string; run: (v: Record<string, any>) => unknown; /** Fields side by side, with the button at their end. */ bar?: boolean; /** More of them below, in columns; then the button is at the end of all. */ below?: Maybe<Field>[]; children?: ReactNode }) {
  const [waiting, wait] = useState(false), { fields, problem, clear, tell } = useProblems(), button = <Submit waiting={waiting}>{submit}</Submit>;
  return <Wrongs value={fields}><form noValidate className={bar ? 'ask' : undefined} onInput={clear} onSubmit={async ev => {
    ev.preventDefault();
    const root = ev.currentTarget;
    wait(true);
    clear();
    try { await run(await read(root, [...list, ...below, ...advanced])); } catch (x) { if (x instanceof Problem && x.code === 'step_up_required') await stepUp(x); else tell(x, root); }
    wait(false);
  }}><div className={bar ? 'ask-fields' : undefined}><Fields list={list} />{bar && !below.length && button}</div>{below.length > 0 && <div className="split below"><Fields list={below} /></div>}{advanced.some(Boolean) && <More label={label}><Fields list={advanced} /></More>}{children}
    {problem && <p className="error" role="alert">{problem}</p>}{(!bar || below.length > 0) && <div className="row form-end">{button}</div>}</form></Wrongs>;
}

/** While dirty, asks before the page or the window is left. The answer can be told that all is saved. */
export function useUnsaved(dirty: boolean, text: string) {
  const now = useRef(dirty);
  now.current = dirty;
  useEffect(() => {
    const warn = (ev: BeforeUnloadEvent) => { if (now.current) ev.preventDefault(); };
    addEventListener('beforeunload', warn);
    unsaved.ask = async () => !now.current || sure(tr`Leave without saving?`, text, tr`Leave`, () => { now.current = false; });
    return () => { removeEventListener('beforeunload', warn); delete unsaved.ask; };
  }, []);
  return now;
}

export type Section = { title: string; note?: ReactNode; fields?: Maybe<Field>[]; body?: ReactNode };
/** A setting that is not a field, in the same two columns. */
export const Setting = ({ title, note, children }: { title: string; note?: ReactNode; children: ReactNode }) => <section className="setting"><div><h2>{title}</h2>{note && <p className="small">{note}</p>}</div><div>{children}</div></section>;
/** Settings: sections with an explanation beside their fields, and a bar that appears once something was changed. */
export function Sheet({ of, run, disabled, text, done = tr`Settings saved.` }: { of: Maybe<Section>[]; run: (v: Record<string, any>) => Promise<unknown>; disabled?: boolean; /** What is lost by leaving. */ text: string; done?: string }) {
  const [touched, touch] = useState(false), [waiting, wait] = useState(false), [round, again] = useState(0), { fields, problem, clear, tell } = useProblems(), saved = useUnsaved(touched, text), list = real(of);
  const change = () => { touch(true); clear(); };
  return <Wrongs value={fields}><form noValidate key={round} className="sheet" onInput={change} onClick={ev => { const b = (ev.target as Element).closest('button'); if (b?.type === 'button' && !b.closest('.save-bar')) change(); }} onSubmit={async ev => {
    ev.preventDefault();
    const root = ev.currentTarget;
    wait(true);
    try { await run(await read(root, list.flatMap(x => x.fields ?? []))); saved.current = false; touch(false); toast(done); refresh(); } catch (x) { if (x instanceof Problem && x.code === 'step_up_required') await stepUp(x); else tell(x, root); }
    wait(false);
  }}><fieldset className="plain" disabled={disabled}>
      {list.map(x => <Setting key={x.title} title={x.title} note={x.note}><Fields list={x.fields ?? []} />{x.body}</Setting>)}</fieldset>
      {touched && !disabled && <div className="save-bar" role="group" aria-label={tr`Changes`}><p role={problem ? 'alert' : 'status'} className={problem ? 'error-text' : undefined}>{problem || (Object.keys(fields).length ? tr`Check the marked fields.` : tr`You have unsaved changes.`)}</p><button type="button" onClick={() => { touch(false); clear(); again(round + 1); }}>{tr`Discard`}</button><Submit waiting={waiting}>{tr`Save`}</Submit></div>}
    </form></Wrongs>;
}

export type Step = { title: string; note?: ReactNode; form?: Maybe<Field>[]; /** Rarely needed, and folded away. */ advanced?: Maybe<Field>[]; body?: ReactNode; /** Runs before the next step, and throws what is wrong. */ check?: (v: Record<string, any>) => unknown };
/** Something made in steps. What was entered is kept when one goes back, and nothing is saved before the last. */
export function Wizard({ start, steps, submit, run, text, begun }: { start: Record<string, any>; steps: (draft: Record<string, any>) => Step[]; submit: string; run: (draft: Record<string, any>) => Promise<unknown>; /** What is lost by leaving. */ text: string; /** All steps can be opened at once, because it exists already. */ begun?: boolean }) {
  const [draft, keep] = useState(start), [n, go] = useState(0), [far, reach] = useState(begun ? 99 : 0), [waiting, wait] = useState(false), [touched, touch] = useState(false), { fields: wrongs, problem, clear, tell } = useProblems();
  const root = useRef<HTMLFormElement>(null), title = useRef<HTMLHeadingElement>(null), first = useRef(true), id = useId(), saved = useUnsaved(touched, text);
  const all = steps(draft), step = all[n]!, last = n === all.length - 1;
  useEffect(() => { if (first.current) first.current = false; else title.current?.focus(); }, [n]);
  const fields = [...step.form ?? [], ...step.advanced ?? []];
  const move = async (to: number) => {
    let d = draft, seen = Math.max(far, to);
    if (to > n || begun) { // further only with what is right here
      wait(true);
      try {
        d = { ...draft, ...await read(root.current!, fields) };
        await step.check?.(d);
        if (to >= all.length) { await run(d); saved.current = false; touch(false); return true; }
      } catch (x) {
        if (x instanceof Problem && x.code === 'step_up_required') await stepUp(x);
        else { tell(x, root.current!); if (!(x instanceof Invalid)) title.current?.scrollIntoView({ block: 'center' }); }
        return false;
      } finally { wait(false); }
    } else try { d = { ...draft, ...await read(root.current!, fields) }; } catch (x) { if (!(x instanceof Invalid)) throw x; d = { ...draft, ...x.rest }; seen = n; } // half filled in: it is kept, and looked at again on the way forward
    clear();
    touch(true);
    keep(d);
    go(to);
    reach(seen);
    return true;
  };
  // Whoever signed in long ago has to confirm it when saving, which leaves the page: better before than after.
  const late = !n && !touched && Date.now() - Date.parse(me().session?.auth_time ?? '') > 45 * 60e3;
  return <Wrongs value={wrongs}><form noValidate ref={root} className="wizard" onInput={() => { touch(true); clear(); }} onSubmit={ev => { ev.preventDefault(); move(n + 1); }}>
    <nav aria-label={tr`Steps`}><ol className="steps-nav">{all.map((x, i) => <li key={x.title} className={i < n ? 'past' : undefined} aria-current={i === n ? 'step' : undefined}>{i !== n && i <= far ? <button type="button" className="link" onClick={() => move(i)}>{x.title}</button> : x.title}</li>)}</ol></nav>
    <div className="step">
      {late && <div className="warning with-action"><p>{tr`You signed in a while ago, so saving will ask you to confirm it’s you. Do it now, and nothing you enter gets lost.`}</p><Button onClick={() => signIn(0)}>{tr`Confirm now`}</Button></div>}
      <section aria-labelledby={id}><h2 id={id} ref={title} tabIndex={-1}><span className="sr">{tr`Step ${n + 1} of ${all.length}:` + ' '}</span>{step.title}</h2>{step.note && <p className="note">{step.note}</p>}
        {problem && <p className="error" role="alert">{problem}</p>}
        <div key={n}>{step.body}<Fields list={step.form ?? []} />{step.advanced?.some(Boolean) && <More label={tr`Advanced`}><Fields list={step.advanced} /></More>}</div></section>
      <div className="row wizard-end">{n > 0 && <button type="button" onClick={() => move(n - 1)}>{tr`Back`}</button>}<span className="space" />{begun && !last && <button type="button" disabled={waiting} onClick={() => move(all.length)}>{submit}</button>}<Submit waiting={waiting}>{last ? submit : tr`Next`}</Submit></div>
    </div>
  </form></Wrongs>;
}

// ------------------------------------------------------------------ dialogs

type Dialog = { title: string; /** Said when it succeeded. */ done?: string; text?: ReactNode; body?: ReactNode; form?: Maybe<Field>[]; submit?: string; danger?: boolean; wide?: boolean; /** Beside the page instead of over it, to look at one thing of a list. */ side?: boolean; run?: (v: Record<string, any>) => unknown };
const dialogs = new Store<(Omit<Dialog, 'done'> & { id: number; end: (v: any) => void })[]>([]);

/**
 * Shows a dialog with text and fields. run gets the values; when it succeeds the dialog closes and
 * its result is returned, otherwise the reason is shown inside. Closing it returns undefined.
 */
export const ask = <T = any,>({ done: said, ...d }: Dialog) => new Promise<T | undefined>(done => dialogs.set([...dialogs.now, { ...d, id: ++ids, end: v => { if (v !== undefined && said) toast(said); done(v); } }]));
/** ask, and load the page again if it was tried: one that failed and was then cancelled may have done a part. */
export const askThen = async (d: Dialog) => { let tried = false; await ask({ ...d, run: v => { tried = true; return d.run?.(v); } }); if (tried) refresh(); };
/** Asks before something that cannot be undone, and does it. */
export const sure = (title: string, text: ReactNode, submit: string, run: () => unknown, done?: string) => ask({ title, text, submit, danger: true, run, done });
export const sureThen = async (title: string, text: ReactNode, submit: string, run: () => unknown, done?: string) => askThen({ title, text, submit, danger: true, run, done });
/** Shows one thing of a list beside the page. */
export const inspect = (title: string, body: ReactNode) => ask({ title, body, submit: tr`Close`, side: true });

/** Shows a secret that is not shown again. */
export const reveal = (title: string, text: string, secret: string | string[]) => ask({ title, text, submit: tr`Close`, body: <Copyable text={Array.isArray(secret) ? secret.join('\n') : secret} /> });

export const Dialogs = () => <>{dialogs.use().map(d => <DialogView key={d.id} d={d} />)}</>;

function DialogView({ d }: { d: (typeof dialogs.now)[number] }) {
  const box = useRef<HTMLDialogElement>(null), result = useRef<unknown>(undefined), id = useId();
  const [waiting, wait] = useState(false), { fields, problem, clear, tell } = useProblems(), running = useRef(false), gone = useRef(false);
  const submit = d.submit ?? tr`Save`;
  useEffect(() => {
    box.current!.showModal();
    box.current!.querySelector<HTMLElement>('input:not([type=hidden]),select,textarea')?.focus();
  }, []);
  // Closing does not stop what was begun: whoever asked hears how it ended, and not that nothing was done.
  const closed = () => { gone.current = true; dialogs.set(dialogs.now.filter(x => x.id !== d.id)); if (!running.current) d.end(result.current); };
  // What stands beside the page goes when one follows a link in it, or clicks on the page.
  return <dialog ref={box} aria-labelledby={id} className={d.side ? 'drawer' : d.wide ? 'wide-dialog' : undefined} onClose={closed} onClick={ev => { if (d.side && (ev.target === box.current || (ev.target as Element).closest('a[href^="#"]'))) box.current!.close(); }}>
    <Wrongs value={fields}><form noValidate onInput={clear} onSubmit={async ev => {
      ev.preventDefault();
      const root = ev.currentTarget;
      wait(true);
      running.current = true;
      clear();
      try {
        result.current = await d.run?.(await read(root, d.form ?? [])) ?? true;
        running.current = false;
        box.current?.close();
      } catch (x) {
        running.current = false;
        if (x instanceof Problem && x.code === 'step_up_required') { box.current?.close(); await stepUp(x); return; }
        if (gone.current) { toast((x as Error).message, true); return; }
        tell(x, root);
        if (!(x instanceof Invalid)) root.querySelector('.dialog-body')!.scrollTo(0, 0);
      } finally { wait(false); if (gone.current) d.end(result.current); }
    }}>
      <header><h2 id={id}>{d.title}</h2>{d.side && <button type="button" className="quiet icon-only" aria-label={tr`Close`} onClick={() => box.current!.close()}><Icon name="no" /></button>}</header>
      <div className="dialog-body">{d.text && <p>{d.text}</p>}
        {problem && <p className="error" role="alert">{problem}</p>}
        {d.body}
        <Fields list={d.form ?? []} /></div>
      {!d.side && <footer>
        {submit !== tr`Close` && <button type="button" onClick={() => box.current!.close()}>{tr`Cancel`}</button>}
        <Submit waiting={waiting} danger={d.danger}>{submit}</Submit>
      </footer>}
    </form></Wrongs>
  </dialog>;
}

// ------------------------------------------------------------------ menus

export type Action = { name: string; icon?: IconName; run?: () => unknown; /** An address instead of something to do. */ to?: string; danger?: boolean; /** Why it cannot be done now. */ off?: string | false; /** One of several, of which one is chosen. */ on?: boolean };
/** Puts what floats below its button, or above it where there is no room. */
function put(box: HTMLElement, by: HTMLElement, end: boolean) {
  if (rtl) end = !end;
  const r = by.getBoundingClientRect(), h = box.offsetHeight, w = box.offsetWidth, up = r.bottom + h + 8 > innerHeight && r.top > h + 8;
  box.style.top = (up ? r.top - h - 4 : r.bottom + 4) + 'px';
  box.style.left = Math.max(8, Math.min(innerWidth - w - 8, end ? r.right - w : r.left)) + 'px';
}
/** A button that unfolds things to do. Arrows go through them, a letter finds one, Escape closes. */
export function Menu({ label = tr`More actions`, button, className, items, end = true, head }: { label?: string; /** What the button shows; three dots without it. */ button?: ReactNode; className?: string; items: Maybe<Action | [title: string, Action[]]>[]; end?: boolean; head?: ReactNode }) {
  const id = useId(), by = useRef<HTMLButtonElement>(null), box = useRef<HTMLDivElement>(null), [open, tell] = useState(false), list = real(items);
  useEffect(() => {
    if (!open) return;
    const shut = (ev: Event) => { if (!(ev.target instanceof Node && box.current?.contains(ev.target))) box.current?.hidePopover(); };
    addEventListener('scroll', shut, true); addEventListener('resize', shut);
    return () => { removeEventListener('scroll', shut, true); removeEventListener('resize', shut); };
  }, [open]);
  if (!list.length) return null;
  const key = (ev: KeyboardEvent) => {
    const all = [...box.current!.querySelectorAll<HTMLElement>('[role^=menuitem]')], i = all.indexOf(document.activeElement as HTMLElement);
    const to = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: all.length - 1 }[ev.key];
    if (to !== undefined) { ev.preventDefault(); all[(to + all.length) % all.length]?.focus(); } else if (ev.key === 'Tab') box.current!.hidePopover();
    else if (ev.key.length === 1 && ev.key !== ' ' && !ev.ctrlKey && !ev.metaKey) [...all.slice(i + 1), ...all].find(x => x.textContent!.toLowerCase().startsWith(ev.key.toLowerCase()))?.focus();
  };
  const one = (a: Action) => {
    const inner = <>{a.icon && <Icon name={a.icon} />}<span>{a.name}</span>{a.on && <Icon name="ok" />}{a.off && <small>{a.off}</small>}</>;
    const common = { role: a.on === undefined ? 'menuitem' : 'menuitemradio', tabIndex: -1, className: a.danger ? 'danger' : undefined, 'aria-checked': a.on, 'aria-disabled': a.off ? true : undefined };
    return a.to !== undefined ? <a key={a.name} {...common} href={a.to} onClick={() => box.current!.hidePopover()}>{inner}</a>
      : <button key={a.name} type="button" {...common} onClick={() => { if (a.off) return; if (a.on === undefined) box.current!.hidePopover(); a.run?.(); }}>{inner}</button>;
  };
  return <><button ref={by} type="button" className={className ?? (button ? undefined : 'quiet icon-only')} aria-haspopup="menu" aria-expanded={open} aria-controls={id} aria-label={button ? undefined : label} popoverTarget={id}>{button ?? <Icon name="more" />}</button>
    <div ref={box} id={id} popover="auto" className="menu" onKeyDown={key} onToggle={ev => { const now = (ev.nativeEvent as ToggleEvent).newState === 'open'; tell(now); if (now) { put(box.current!, by.current!, end); box.current!.querySelector<HTMLElement>('[role^=menuitem]')?.focus({ preventScroll: true }); } }}>{head}
      <div role="menu" aria-label={label}>{list.map((x, i) => Array.isArray(x) ? <div key={x[0]} role="group" aria-label={x[0]}><p aria-hidden="true">{x[0]}</p>{x[1].map(one)}</div> : <Fragment key={i}>{one(x)}</Fragment>)}</div></div></>;
}

/** One hint for all that carry data-tip: what an icon alone means. Its name for screen readers is on the icon's button. */
export function Tips() {
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    let now: HTMLElement | null = null, timer = 0;
    const hide = () => { clearTimeout(timer); now = null; if (box.current?.matches(':popover-open')) box.current.hidePopover(); };
    const show = (ev: Event) => {
      const e = ev.target instanceof Element ? ev.target.closest<HTMLElement>('[data-tip]') : null;
      if (e === now) return;
      hide();
      if (!e?.dataset.tip) return;
      now = e;
      timer = setTimeout(() => {
        const b = box.current;
        if (!b || !e.isConnected || !e.checkVisibility()) return;
        b.textContent = e.dataset.tip!;
        b.showPopover();
        const r = e.getBoundingClientRect();
        b.style.top = r.top + r.height / 2 - b.offsetHeight / 2 + 'px';
        b.style.left = (rtl ? r.left - b.offsetWidth - 8 : r.right + 8) + 'px';
      }, ev.type === 'focusin' ? 0 : 350) as unknown as number;
    };
    const key = (ev: Event) => { if ((ev as unknown as KeyboardEvent).key === 'Escape') hide(); };
    addEventListener('pointerover', show); addEventListener('focusin', show); addEventListener('keydown', key); addEventListener('pointerdown', hide);
    return () => { hide(); removeEventListener('pointerover', show); removeEventListener('focusin', show); removeEventListener('keydown', key); removeEventListener('pointerdown', hide); };
  }, []);
  return <div ref={box} className="tip" popover="manual" aria-hidden="true" />;
}

// ------------------------------------------------------------------ states

/** What stands on a page until its data is there, or why it is not. */
export function Wait({ on, rows = 6 }: { on: Loaded<unknown>; rows?: number }) {
  if (on.error) return <Failure error={on.error} />;
  return <div className="skeleton" role="status"><span className="sr">{tr`Loading …`}</span>{Array.from({ length: rows }, (_, i) => <i key={i} />)}</div>;
}
export function Failure({ error }: { error: Error }) {
  const level = error instanceof Problem && error.code === 'step_up_required';
  if (error instanceof Problem && error.status === 401) return null; // on the way to the sign-in pages
  return <div className="failure"><Icon name="alert" /><h2>{level ? tr`Confirm it’s you` : tr`This could not be loaded`}</h2><p role="alert">{error.message}</p>{level ? <Button tone="primary" onClick={() => signIn(2)}>{tr`Sign in again`}</Button> : <Button onClick={refresh}>{tr`Try again`}</Button>}</div>;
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
  render() { return this.state.error ? <div className="failure"><Icon name="alert" /><h1>{tr`This page stopped working`}</h1><p role="alert">{tr`Nothing was changed. If it happens again, tell whoever runs this server.`}</p><Button onClick={() => location.reload()}>{tr`Reload the page`}</Button></div> : this.props.children; }
}

const short = new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' });
export const When = ({ at: s, none = tr`Never` }: { at?: string | null; none?: string }) => s ? <time dateTime={s} title={s}>{short.format(new Date(s))}</time> : <span className="none">{none}</span>;
const relative = new Intl.RelativeTimeFormat(locale, { numeric: 'auto' });
export function Ago({ at: s }: { at?: string | null }) {
  if (!s) return <span className="none">{tr`Never`}</span>;
  const sec = (new Date(s).getTime() - Date.now()) / 1000, abs = Math.abs(sec);
  const [n, unit] = abs < 60 ? [sec, 'second'] : abs < 3600 ? [sec / 60, 'minute'] : abs < 86400 ? [sec / 3600, 'hour'] : [sec / 86400, 'day'];
  return <time dateTime={s} title={short.format(new Date(s))}>{relative.format(Math.round(n as number), unit as 'day')}</time>;
}
/** For what is only known by the day, in UTC: an hour would be made up. */
export const Day = ({ at: s }: { at?: string | null }) => s ? <time dateTime={s.slice(0, 10)}>{((d: string) => d[0]!.toUpperCase() + d.slice(1))(relative.format(Math.floor(Date.parse(s.slice(0, 10)) / 864e5) - Math.floor(Date.now() / 864e5), 'day'))}</time> : <span className="none">{tr`Never`}</span>;
export const number = new Intl.NumberFormat(locale), percent = new Intl.NumberFormat(locale, { style: 'percent' }), tenths = new Intl.NumberFormat(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
export const bytes = (n: number) => { for (const u of ['bytes', 'kB', 'MB', 'GB']) { if (n < 1000 || u === 'GB') return new Intl.NumberFormat(locale, { maximumFractionDigits: n < 10 && u !== 'bytes' ? 1 : 0 }).format(n) + ' ' + u; n /= 1000; } };

type Tone = 'good' | 'bad' | 'warn' | undefined;
const tones: Record<string, Tone> = { active: 'good', approved: 'good', allow: 'good', published: 'good', success: 'good', ok: 'good', current: 'good', on: 'good', deny: 'bad', denied: 'bad', failure: 'bad', rejected: 'bad', refused: 'bad', suspended: 'bad', silent: 'bad', critical: 'bad', high: 'bad', invited: 'warn', pending: 'warn', review: 'warn', indeterminate: 'warn', warning: 'warn', behind: 'warn' };
const says: Record<string, string> = {
  active: tr`Active`, approved: tr`Approved`, published: tr`Published`, success: tr`Success`, ok: tr`Success`, current: tr`Current`, on: tr`On`, allow: tr`Allowed`, deny: tr`Denied`, denied: tr`Denied`, indeterminate: tr`No decision`, failure: tr`Failure`, rejected: tr`Rejected`, refused: tr`Refused`,
  suspended: tr`Suspended`, silent: tr`Silent`, critical: tr`Critical`, high: tr`High`, warning: tr`Warning`, info: tr`Note`, invited: tr`Invited`, pending: tr`Pending`, review: tr`In review`, behind: tr`Behind`, cancelled: tr`Cancelled`, draft: tr`Draft`, expired: tr`Expired`, next: tr`Next`, retired: tr`Retired`, revoked: tr`Revoked`, used: tr`Used`,
};
export const tone = (s: string) => tones[s];
/** A property, or with a tone a state: a mark whose shape tells it too, and the word. */
export const Tag = ({ children, tone }: { children: ReactNode; tone?: Tone }) => <span className={'tag ' + (tone ?? '')}>{children}</span>;
/** A state by its name, in its color. */
export const State = ({ of }: { of: string }) => <Tag tone={tone(of)}>{says[of] ?? plain(of)}</Tag>;
export const Tags = ({ of }: { of?: string[] | null }) => <>{of?.map(x => <Tag key={x}>{x}</Tag>)}</>;

// ------------------------------------------------------------------ parts of pages

export const Button = ({ children, onClick, tone, disabled, title, icon, label, expanded }: { children?: ReactNode; onClick: () => unknown; tone?: 'primary' | 'danger' | 'link' | 'quiet'; disabled?: boolean; title?: string; icon?: IconName; /** The name of a button that is only an icon. */ label?: string; /** Whether what it unfolds is open. */ expanded?: boolean }) => {
  const [waiting, wait] = useState(false), there = useRef(true);
  useEffect(() => { there.current = true; return () => { there.current = false; }; }, []);
  return <button type="button" title={title ?? label} aria-label={label} aria-expanded={expanded} className={[tone, !children && 'icon-only'].filter(Boolean).join(' ') || undefined} disabled={disabled || waiting} data-waiting={waiting || undefined} onClick={async () => {
    wait(true);
    try { await onClick(); } finally { if (there.current) wait(false); }
  }}>{icon && <Icon name={icon} />}{children}</button>;
};
export const Link = ({ to, children }: { to: (string | number)[]; children: ReactNode }) => <a href={at(...to)}>{children}</a>;
/** A link that looks like a button. */
export const Go = ({ to, children, tone, icon }: { to: (string | number)[]; children: ReactNode; tone?: 'primary' | 'quiet'; icon?: IconName }) => <a className={'button ' + (tone ?? '')} href={at(...to)}>{icon && <Icon name={icon} />}{children}</a>;
export const Out = ({ href, children }: { href: string; children: ReactNode }) => <a className="out" href={href} target="_blank" rel="noreferrer">{children}<Icon name="out" /></a>;
export const docs = 'https://github.com/bloopdex/wardreeve/blob/main/docs/';

/** A person as their initials, in a color of their own; what is no person is square. */
export function Avatar({ name, kind = 'user', big }: { name: string; kind?: 'user' | 'group' | 'service' | 'app'; big?: boolean }) {
  const parts = name.split(/[^\p{L}\p{N}]+/u).filter(Boolean), first = [...parts[0] ?? '?'], two = ((first[0] ?? '') + (parts.length > 1 ? [...parts.at(-1)!][0] : first[1] ?? '')).toUpperCase(), hue = [...name].reduce((a, c) => (a * 31 + c.codePointAt(0)!) % 997, 7) % 6;
  return <span className={'avatar ' + kind + ' hue' + hue + (big ? ' big' : '')} aria-hidden="true">{kind === 'group' ? <Icon name="groups" /> : kind === 'service' ? <Icon name="services" /> : two}</span>;
}
/** The first cell of a row: what the thing looks like, its name, and a line below. */
export const Lead = ({ mark, children, note }: { mark?: ReactNode; children: ReactNode; note?: ReactNode }) => <span className="lead-cell">{mark}<span><span className="name">{children}</span>{note && <small>{note}</small>}</span></span>;

type Trail = [string, ...(string | number)[]];
export type TabList = { now: string; list: Maybe<Trail>[] };
/** The title of a page, what it is for, and what one can do on it. */
export function Head({ title, name, lead, children, up, tabs, mark, state }: { title: ReactNode; /** For the window, if title is not text. */ name?: string; lead?: ReactNode; children?: ReactNode; up?: Trail | Trail[]; tabs?: TabList; mark?: ReactNode; /** How the thing is, beside its name. */ state?: ReactNode }) {
  const said = name ?? (typeof title === 'string' ? title : '');
  useEffect(() => { document.title = said + ' – ' + tenant; }, [said]);
  const above = (Array.isArray(up?.[0]) ? up : up ? [up] : []) as Trail[];
  return <><header className={tabs ? 'head tabbed' : 'head'}>{above.length > 0 && <nav className="up" aria-label={tr`Breadcrumb`}><ol>{above.map(x => <li key={x[0]}><a href={at(...x.slice(1))}>{x[0]}</a></li>)}<li aria-current="page">{said || '…'}</li></ol></nav>}
    <div className="title">{mark}<div className="what"><div className="line"><h1>{title}</h1>{state}</div>{lead && <p className="lead">{lead}</p>}</div>{children && <div className="row acts">{children}</div>}</div></header>{tabs && <Tabs {...tabs} />}</>;
}
/** A part of a page: a heading, what it is about, and what belongs to it. */
export const Panel = ({ title, note, children, actions, id }: { title?: ReactNode; note?: ReactNode; children?: ReactNode; actions?: ReactNode; id?: string }) => <section className="panel" id={id}>{title && <div className="title"><h2>{title}</h2>{actions && <div className="row">{actions}</div>}</div>}{note && <p className="note">{note}</p>}{children}</section>;
export const Row = ({ children }: { children: ReactNode }) => <div className="row">{children}</div>;
/** What there is instead of a list, why, and how to begin. */
export const Empty = ({ children, action, title, icon }: { children?: ReactNode; action?: ReactNode; title?: ReactNode; icon?: IconName }) => <div className="empty">{icon && <Icon name={icon} />}{title && <p className="empty-title">{title}</p>}{children && <p>{children}</p>}{action && <div className="row">{action}</div>}</div>;
export function Tabs({ list, now }: TabList) {
  const box = useRef<HTMLElement>(null);
  useLayoutEffect(() => { const b = box.current, e = b?.querySelector<HTMLElement>('[aria-current]'); if (e && b && b.scrollWidth > b.clientWidth) b.scrollLeft = rtl ? e.offsetLeft + e.offsetWidth - b.offsetLeft - b.clientWidth + 24 : e.offsetLeft - b.offsetLeft - 24; }, [now]);
  return <nav ref={box} className="tabs" aria-label={tr`Sections of this page`}>{real(list).map(x => <a key={x[0]} href={at(...x.slice(1))} aria-current={x.at(-1) === now ? 'page' : undefined}>{x[0]}</a>)}</nav>;
}
/** A few alternatives, of which one is on. As links they are kept in the address. */
export const Segments = ({ label, list, now, set }: { label: string; list: [key: string, name: string, to?: string][]; now: string; set?: (k: string) => void }) => <div className="segments" role="group" aria-label={label}>{list.map(([k, name, to]) => to !== undefined ? <a key={k} href={to} aria-current={k === now ? 'true' : undefined}>{name}</a> : <button key={k} type="button" aria-pressed={k === now} onClick={() => set!(k)}>{name}</button>)}</div>;
export const Facts = ({ list }: { list: Maybe<[string, ReactNode]>[] }) => <dl className="facts">{real(list).map(x => <Fragment key={x[0]}><dt>{x[0]}</dt><dd>{x[1] === undefined || x[1] === null || x[1] === '' || x[1] === false ? <span className="none">–</span> : x[1]}</dd></Fragment>)}</dl>;
/** Raw data and identifiers. They are there for developers who switched them on. */
export function Technical({ of, children, label = tr`Technical details` }: { of?: Record<string, unknown>; children?: ReactNode; label?: string }) {
  return technical.use() ? <details className="technical"><summary>{label}</summary>{of && <Facts list={Object.entries(of).filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => [k, typeof v === 'string' || typeof v === 'number' ? <code>{v}</code> : <Json of={v} />])} />}{children}</details> : null;
}
export const Json = ({ of }: { of: unknown }) => <pre tabIndex={0}>{JSON.stringify(of, null, 2)}</pre>;
export const More = ({ label, children, open }: { label: ReactNode; children: ReactNode; open?: boolean }) => <details open={open}><summary>{label}</summary>{children}</details>;

/** Text to take along, such as an address or an example. In a line it is one value; otherwise a block of code. */
export function Copyable({ text, label, line, title }: { text: string; label?: string; line?: boolean; /** What the block is, above it. */ title?: string }) {
  const box = useRef<HTMLElement>(null), [done, set] = useState(false);
  const copy = <button type="button" className="quiet copy" title={line ? tr`Copy` : undefined} aria-label={line ? tr`Copy ${lower(label ?? tr`this`)}` : undefined} onClick={async () => {
    try { await navigator.clipboard.writeText(text); set(true); setTimeout(() => set(false), 2000); } catch { getSelection()?.selectAllChildren(box.current!); }
  }}><Icon name={done ? 'ok' : 'copy'} />{!line && (done ? tr`Copied` : tr`Copy`)}</button>;
  return line ? <span className="copy-line"><code ref={box}>{text}</code>{copy}</span> : <div className={title ? 'copyable titled' : 'copyable'}>{title && <p>{title}</p>}<pre ref={box as RefObject<HTMLPreElement>} tabIndex={0} aria-label={label ?? title}>{text}</pre>{copy}</div>;
}

export type Col<T> = [heading: string, cell: (r: T) => ReactNode, /** With it the table can be sorted by this column. */ order?: (r: T) => string | number];
export type Bulk<T> = { name: string; danger?: boolean; run: (rows: T[]) => unknown };
type TableProps<T> = { /** What can be done with several rows at once. */ bulk?: Maybe<Bulk<T>>[]; cols: Maybe<Col<T>>[]; rows: T[]; name: string; none?: ReactNode; /** What a row is found by; with it long lists get a filter. */ text?: (r: T) => string; more?: ReactNode; /** What can be done with one row, as a menu at its end. */ menu?: (r: T) => Maybe<Action>[]; /** What a row is called for a screen reader. */ called?: (r: T) => string };
/** Rows with the same facts about each. On a narrow screen every row becomes a small list, with the headings as labels. */
export function Table<T>({ cols, rows, name, none = tr`Nothing here yet.`, text, more, bulk, menu, called = text }: TableProps<T>) {
  const [q, set] = useState(''), [by, sort] = useState<{ col: number; down: boolean } | null>(null), [ticked, tick] = useState<T[]>([]);
  if (!rows.length) return typeof none === 'string' ? <Empty>{none}</Empty> : <>{none}</>;
  const list = real(cols), shown = q && text ? rows.filter(r => text(r).toLowerCase().includes(q.toLowerCase())) : [...rows], key = by && list[by.col]?.[2];
  if (key) shown.sort((a, b) => { const x = key(a), y = key(b); return (typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), locale, { numeric: true })) * (by.down ? -1 : 1); });
  const actions = real(bulk), chosen = ticked.filter(r => rows.includes(r)), whole = shown.length > 0 && shown.every(r => chosen.includes(r)), menus = !!menu && rows.some(r => real(menu(r)).length), say = (r: T, i: number) => called?.(r) ?? tr`row ${i + 1}`;
  return <div className="data">{text && rows.length > 8 && <div className="toolbar"><div className="find-in"><Icon name="search" /><input type="search" aria-label={tr`Filter ${lower(name)}`} placeholder={tr`Filter ${lower(name)}`} value={q} onChange={ev => set(ev.target.value)} /></div>{q && <span className="small" role="status">{tr`${shown.length} of ${rows.length}`}</span>}</div>}
    {chosen.length > 0 && <div className="bulk" role="group" aria-label={tr`Actions for the selection`}><strong>{trn(chosen.length, '# selected', '# selected')}</strong>{actions.map(b => <Button key={b.name} tone={b.danger ? 'danger' : undefined} onClick={async () => { await b.run(chosen); tick([]); }}>{b.name}</Button>)}<Button tone="quiet" onClick={() => tick([])}>{tr`Clear`}</Button></div>}
    <div className="scroll" tabIndex={0} role="region" aria-label={name}><table role="table"><thead role="rowgroup"><tr role="row">{actions.length > 0 && <th className="tick" scope="col" role="columnheader"><input type="checkbox" aria-label={tr`Select all`} checked={whole} ref={el => { if (el) el.indeterminate = !whole && chosen.length > 0; }} onChange={() => tick(whole ? [] : shown)} /></th>}{list.map(([t, , order], i) => <th key={i} scope="col" role="columnheader" className={t ? undefined : 'end'} aria-sort={by?.col === i ? by.down ? 'descending' : 'ascending' : undefined}>{order ? <button type="button" className="sort" onClick={() => sort(by?.col === i ? by.down ? null : { col: i, down: true } : { col: i, down: false })}>{t}</button> : t || <span className="sr">{tr`Actions`}</span>}</th>)}{menus && <th scope="col" role="columnheader" className="end"><span className="sr">{tr`More actions`}</span></th>}</tr></thead>
      <tbody role="rowgroup">{shown.map((r, i) => <tr role="row" key={(r as any).id ?? i} className={chosen.includes(r) ? 'chosen-row' : undefined}>{actions.length > 0 && <td role="cell" className="tick"><input type="checkbox" aria-label={tr`Select ${say(r, i)}`} checked={chosen.includes(r)} onChange={ev => tick(ev.target.checked ? [...chosen, r] : chosen.filter(x => x !== r))} /></td>}{list.map(([t, cell], j) => <td role="cell" key={j} data-label={t || undefined} className={t ? undefined : 'end'}>{cell(r)}</td>)}{menus && <td role="cell" className="end menu-cell"><Menu label={tr`Actions for ${say(r, i)}`} items={menu!(r)} /></td>}</tr>)}</tbody></table>{!shown.length && <Empty>{tr`Nothing matches “${q}”.`}</Empty>}</div>{more}</div>;
}

/** A list that loads further rows on demand. The cols may need what came with the rows, such as names. */
export function Pages<T, P extends Paged<T> = Paged<T>>({ path, query, cols = [], list, ...table }: Omit<TableProps<T>, 'rows' | 'more' | 'cols'> & { path: string; query?: Record<string, any>; cols?: Maybe<Col<T>>[] | ((pages: P[]) => Maybe<Col<T>>[]); /** Something else than a table. */ list?: (rows: T[]) => ReactNode }) {
  const [more, set] = useState<{ key: string; pages: P[] }>({ key: '', pages: [] }), before = useRef<P[]>(undefined);
  const first = useData(() => get<P>(path, query).then(v => { set({ key: '', pages: [] }); return v; }), path, query);
  // While other rows are on their way the old ones stay, so that a list does not flicker with every letter of a search.
  if (!first.data && (first.error || !before.current)) return <Wait on={first} />;
  const key = JSON.stringify([path, query]), pages = first.data ? [first.data, ...(more.key === key ? more.pages : [])] : before.current!, next = first.data && pages.at(-1)!.next, rows = pages.flatMap(x => x.items);
  before.current = pages;
  const button = next && <div className="more"><Button onClick={() => attempt(async () => {
    const r = await get<P>(path, { ...query, after: next });
    set({ key, pages: [...pages.slice(1), r] });
  })}>{tr`Load more`}</Button></div>;
  if (list) return rows.length || next ? <>{list(rows)}{button}</> : typeof table.none === 'object' ? <>{table.none}</> : <Empty>{table.none ?? tr`Nothing here yet.`}</Empty>;
  return <Table {...table} cols={typeof cols === 'function' ? cols(pages) : cols} rows={rows} more={button} />;
}

/** A search that finds while one types. The address keeps what was looked for, so that going back works. */
export function Search({ label, value = '', to, change }: { label: string; value?: string; /** The address for what is looked for. */ to: (q: string) => string; change: (q: string) => void }) {
  const [text, type] = useState(value), timer = useRef(0), sent = useRef(value);
  useEffect(() => () => clearTimeout(timer.current), []);
  useEffect(() => { if (value !== sent.current) { clearTimeout(timer.current); type(sent.current = value); } }, [value]); // such as when all filters are cleared
  const say = (s: string) => { clearTimeout(timer.current); sent.current = s.trim(); change(s.trim()); history.replaceState(null, '', to(s.trim())); };
  return <div className="find-in" role="search"><Icon name="search" /><input type="search" aria-label={label} placeholder={label} value={text} maxLength={200} onChange={ev => { const s = ev.target.value; type(s); clearTimeout(timer.current); timer.current = setTimeout(() => say(s), 250) as unknown as number; }} onKeyDown={ev => { if (ev.key === 'Enter') { ev.preventDefault(); say(text); } }} /></div>;
}

/** One of a few, each with a line about it. */
export const Radios = ({ label, name, value, set, of }: { label: string; name: string; value: string; set: (v: string) => void; of: { value: string; label: ReactNode; note?: ReactNode }[] }) => <div className="radios" role="radiogroup" aria-label={label}>{of.map(o => <label key={o.value}><input type="radio" name={name} value={o.value} checked={o.value === value} onChange={() => set(o.value)} /><span>{o.label}</span>{o.note && <small>{o.note}</small>}</label>)}</div>;

/** One number with what it means, in a row of others. */
export const Figure = ({ label, value, note, to }: { label: string; value: ReactNode; note?: ReactNode; to?: string[] }) => {
  const inner = <><span className="label">{label}</span><strong>{value}</strong>{note && <span className="small">{note}</span>}</>;
  return to ? <a className="figure" href={at(...to)}>{inner}</a> : <div className="figure">{inner}</div>;
};

export { busy, canAll, p, wrong };
