// The policy studio: versions of an application's model and policies, from a draft to the active one.
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { word, api, get, go, lines, p, plain, refresh, suggest, tuple, useData, wrong, type Paged } from './lib';
import type { App, Diff, Findings, Impact, Model, PolicyInfo, Version as Raw } from './types';
import { Conditions, Decision, TryVersion, reasonOf } from './explorer';
import { Party, Thing, refOf } from './names';
import type { May } from './apps';
import { Button, Copyable, Empty, Go, Head, Lead, Link, Menu, More, Out, Panel, Row, State, Table, Tag, Tags, Wait, When, act, attempt, docs, sure, sureThen, toast, useUnsaved } from './ui';
import { rtl, tr, trn } from './i18n.ts';

type Version = Raw & { model: Model; scenarios: unknown };
const Badge = ({ v }: { v: Raw }) => v.active ? <Tag tone="good">{tr`Active`}</Tag> : <State of={v.state} />;

export function Versions({ app, may }: { app: App; may: May }) {
  const q = useData(() => get<Paged<Raw>>(p`applications/${app.id}/versions`), app.id);
  if (!q.data) return <Wait on={q} />;
  const items = q.data.items, begin = may('policies.write') && <Go tone="primary" icon="plus" to={['apps', app.slug, 'policies', 'new']}>{items.length ? tr`New version` : tr`Write the first version`}</Go>;
  return <Panel title={tr`Policies`} note={tr`Each version holds the model of your objects, the policies, and test scenarios. One version is active. A new one is written, checked, compared and then published.`} actions={items.length > 0 && begin}>
    <Table name={tr`Versions`} rows={items} none={<Empty icon="edit" title={tr`No policies yet`} action={begin}>{tr`Until a version is active, every request is denied. You start from a small example that works.`}</Empty>} cols={[[tr`Version`, v => <Lead note={v.note}><Link to={['apps', app.slug, 'policies', v.version]}>{tr`Version ${v.version}`}</Link></Lead>], [tr`Status`, v => <><Badge v={v} />{v.approved_by && <> <Tag>{tr`Approved`}</Tag></>}</>], [tr`Written by`, v => <Party of={v.created_by} />], [tr`Created`, v => <When at={v.created_at} />], [tr`Published`, v => <When at={v.published_at} none="–" />]]} />
  </Panel>;
}

const starter = (slug: string) => ({
  model: { types: { document: { relations: { owner: { subjects: ['user'], implies: ['viewer'] }, viewer: { subjects: ['user', 'group#member'] } }, actions: { read: ['viewer'], write: ['owner'] }, attributes: { confidential: 'bool?' } } }, context: {} },
  policies: (tr`// Relations in the model already allow read and write. Policies add or refuse.
@id("confidential-needs-second-factor")
@message("Confidential documents need a sign-in with two factors")
forbid (principal, action, resource is document)
when { resource has confidential && resource.confidential }
unless { context.sys.aal >= 2 };` + '\n'),
  scenarios: { users: { ana: {}, ben: {} }, tuples: [slug + '.document:1#owner@user:ana'], tests: [{ name: tr`the owner writes`, principal: 'ana', action: 'write', resource: { type: slug + '.document', id: '1' }, expect: 'allow' }, { name: tr`a stranger does not read`, principal: 'ben', action: 'read', resource: { type: slug + '.document', id: '1' }, expect: 'deny' }, { name: tr`confidential needs two factors`, principal: 'ana', action: 'read', resource: { type: slug + '.document', id: '1', attributes: { confidential: true } }, expect: 'deny' }] },
});
const snippets: [string, string][] = [
  [tr`A permit`, '\n@id("name-of-the-rule")\n@description("Who may do what, and why")\npermit (principal, action == Action::"read", resource)\nwhen { principal.department == "sales" };\n'],
  [tr`A prohibition`, ('\n' + tr`@id("name-of-the-rule")
@message("Shown to the person who is refused")
forbid (principal, action, resource)
unless { context.sys.aal >= 2 };` + '\n')],
  [tr`Only at certain hours`, ('\n' + tr`@id("office-hours")
forbid (principal, action, resource)
unless { context.sys.weekday <= 5 && context.sys.hour >= 8 && context.sys.hour < 18 };` + '\n')],
  [tr`With an approval`, '\n@id("needs-approval")\n@obligation("require_approval 1")\npermit (principal, action == Action::"write", resource)\nwhen { context.sys.granted };\n'],
];

// ------------------------------------------------------------------ editor

const patterns = {
  cedar: /(\/\/.*)|("(?:[^"\\\n]|\\.)*"?)|(@\w+)|\b(permit|forbid|when|unless|principal|action|resource|context|in|is|has|like|if|then|else|true|false)\b/g,
  json: /(\/\/.*)|("(?:[^"\\\n]|\\.)*"(?=\s*:))|("(?:[^"\\\n]|\\.)*"?)|\b(true|false|null)\b/g,
};
const colors = { cedar: ['hl-c', 'hl-s', 'hl-a', 'hl-k'], json: ['hl-c', 'hl-k', 'hl-s', 'hl-a'] };
type Language = keyof typeof patterns;

function paint(line: string, language: Language): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  for (const m of line.matchAll(patterns[language])) {
    out.push(line.slice(last, m.index), <span key={m.index} className={colors[language][m.slice(1).findIndex(x => x !== undefined)]}>{m[0]}</span>);
    last = m.index + m[0].length;
  }
  out.push(line.slice(last));
  return out;
}

/**
 * A real text area, so that every browser and screen reader knows it, over a colored copy of its text.
 * What fits at the caret is offered below it: arrows choose, Enter takes, Escape hides, Ctrl+Space asks.
 */
function Editor({ label, value, change, language, readOnly, bad, model }: { label: string; value: string; change: (v: string) => void; language: Language; readOnly: boolean; bad?: Map<number, string>; model?: Model }) {
  const area = useRef<HTMLTextAreaElement>(null), mark = useRef<HTMLSpanElement>(null), id = useId(), caret = useRef<number | null>(null);
  const [offer, propose] = useState<{ at: number; typed: string; options: string[]; pick: number } | null>(null), [place, put] = useState({ left: 0, top: 0 });
  const look = (asked: boolean) => {
    const e = area.current!;
    if (!model || readOnly || e.selectionStart !== e.selectionEnd) return propose(null);
    const s = suggest(e.value.slice(0, e.selectionStart), model);
    propose(s.options.length && (asked || s.typed.length > 0 || /[."]$/.test(e.value.slice(0, e.selectionStart))) ? { at: e.selectionStart, typed: s.typed, options: s.options.slice(0, 10), pick: asked ? 0 : -1 } : null);
  };
  const insert = (from: number, to: number, text: string) => { caret.current = from + text.length; change(value.slice(0, from) + text + value.slice(to)); propose(null); };
  const take = (o: NonNullable<typeof offer>, i: number) => insert(o.at - o.typed.length, o.at, o.options[i]!);
  useLayoutEffect(() => { if (caret.current !== null) { area.current!.setSelectionRange(caret.current, caret.current); caret.current = null; } });
  useLayoutEffect(() => { if (offer && mark.current) put({ left: mark.current.offsetLeft, top: mark.current.offsetTop + 22 }); }, [offer]);
  const key = (ev: KeyboardEvent<HTMLTextAreaElement>) => {
    if (ev.nativeEvent.isComposing || readOnly) return;
    if (ev.key === ' ' && ev.ctrlKey) { ev.preventDefault(); look(true); return; }
    if (offer) {
      const step = { ArrowDown: 1, ArrowUp: -1 }[ev.key];
      if (step) { ev.preventDefault(); propose({ ...offer, pick: (offer.pick + step + offer.options.length) % offer.options.length }); return; }
      if (ev.key === 'Escape') { ev.preventDefault(); propose(null); return; }
      if (ev.key === 'Enter' && offer.pick >= 0) { ev.preventDefault(); take(offer, offer.pick); return; }
    }
    // Tab leaves the field, as everywhere; Enter keeps the indentation.
    if (ev.key === 'Enter') {
      const e = ev.currentTarget, before = value.slice(0, e.selectionStart), indent = /[ \t]*/.exec(before.slice(before.lastIndexOf('\n') + 1))![0];
      if (indent) { ev.preventDefault(); insert(e.selectionStart, e.selectionEnd, '\n' + indent); }
    }
  };
  // Where the caret is, for the list below it, stands in a hidden copy with the same letters.
  return <div className="editor">
    <pre aria-hidden="true">{value.split('\n').map((l, i) => <span key={i} className={bad?.has(i + 1) ? 'ln bad' : 'ln'} data-n={i + 1}>{paint(l, language)}{'\n'}</span>)}</pre>
    {offer && <pre aria-hidden="true" className="ghost">{value.slice(0, offer.at - offer.typed.length)}<span ref={mark} /></pre>}
    <textarea ref={area} aria-label={label} aria-describedby={bad?.size ? id + 'p' : undefined} aria-autocomplete={model ? 'list' : undefined} aria-controls={offer ? id : undefined} aria-activedescendant={offer && offer.pick >= 0 ? id + offer.pick : undefined}
      spellCheck={false} autoCapitalize="none" autoComplete="off" readOnly={readOnly} value={value} onChange={ev => { change(ev.target.value); look(false); }} onKeyDown={key} onBlur={() => propose(null)} />
    {offer && <ul className="offer" id={id} role="listbox" aria-label={tr`Suggestions`} style={place}>{offer.options.map((o, i) => <li key={o} id={id + i} role="option" aria-selected={i === offer.pick} onMouseDown={ev => { ev.preventDefault(); take(offer, i); }}>{o}</li>)}</ul>}
    {bad && bad.size > 0 && <p className="sr" id={id + 'p'}>{[...bad].map(([n, text]) => tr`Line ${n}: ${text}`).join('. ')}</p>}
  </div>;
}

// ------------------------------------------------------------------ one version

type Texts = { policies: string; model: string; scenarios: string; note: string };
const names = { policies: tr`Policies`, model: tr`Model`, scenarios: tr`Scenarios`, schema: tr`Cedar schema` };
type Tab = keyof typeof names;

function parse(t: Texts) {
  const out: { policies: string; note: string; model?: Model; scenarios?: unknown } = { policies: t.policies, note: t.note };
  for (const k of ['model', 'scenarios'] as const) try { out[k] = JSON.parse(t[k]); } catch (x) { throw wrong(tr`${k === 'model' ? tr`The model` : tr`The scenarios`} cannot be read: ${(x as Error).message}`); }
  return out;
}

type Trail = [string, ...string[]][];
export function Studio({ app, may, id, up }: { app: App; may: May; id: string; up: Trail }) {
  const path = p`applications/${app.id}/versions`, fresh = id === 'new';
  const q = useData(async () => {
    const all = (await get<Paged<Raw>>(path)).items, from = all.find(x => x.active) ?? all[0];
    const v = !fresh ? await get<Version>(path + p`/${id}`) : from ? { ...await get<Version>(path + '/' + from.version), note: '' } : { ...starter(app.slug), note: '' } as unknown as Version;
    return { all, v };
  }, app.id, id);
  if (!q.data) return <><Head title={fresh ? tr`New version` : tr`Version ${id}`} up={up} /><Wait on={q} /></>;
  return <Desk up={up} key={fresh ? 'new' : q.data.v.version + q.data.v.state} app={app} may={may} path={path} fresh={fresh} {...q.data} />;
}

function Desk({ app, may, path, fresh, all, v, up }: { up: Trail; app: App; may: May; path: string; fresh: boolean; all: Raw[]; v: Version }) {
  const write = may('policies.write'), draft = fresh || v.state === 'draft', editing = draft && write, n = v.version;
  const start = useMemo<Texts>(() => ({ policies: v.policies ?? '', model: JSON.stringify(v.model, null, 2), scenarios: JSON.stringify(v.scenarios ?? { tests: [] }, null, 2), note: v.note ?? '' }), []);
  const [texts, set] = useState(start), [saved, keep] = useState(start), [tab, show] = useState<Tab>('policies');
  const [found, find] = useState<{ f?: Findings; broken?: string } | null>(null), [checking, check] = useState(false);
  const dirty = (Object.keys(texts) as (keyof Texts)[]).some(k => texts[k] !== saved[k]), now = useUnsaved(dirty, tr`Your changes to this version are not saved.`);
  const last = useRef<object>(v); // as the server had it
  const known = useRef<Model>(v.model); // the last model that could be read, for suggestions

  // Checks what is on the screen, also as one types. Only the latest answer counts.
  const judge = useCallback(async (t: Texts, wanted: () => boolean) => {
    check(true);
    try {
      const body = parse(t);
      known.current = body.model!;
      const f = await api<Findings>('POST', p`applications/${app.id}/validate`, body);
      if (wanted()) find({ f });
    } catch (x) { if (wanted()) find({ broken: (x as Error).message }); }
    if (wanted()) check(false);
  }, [app.id]);
  useEffect(() => {
    let wanted = true;
    const timer = setTimeout(() => judge(texts, () => wanted), found ? 600 : 0);
    return () => { wanted = false; clearTimeout(timer); };
  }, [texts.policies, texts.model, texts.scenarios]);

  const save = async (): Promise<number | undefined> => {
    if (!dirty && !fresh) return n;
    const r = await attempt(() => fresh ? api<Raw>('POST', path, parse(texts)) : api<Raw>('PUT', path + '/' + n, parse(texts), undefined, last.current));
    if (!r || r === true) return undefined;
    last.current = r;
    keep(texts);
    now.current = false;
    toast(tr`Version ${r.version} was saved.`);
    return r.version;
  };
  const saveThen = async (then?: (n: number) => Promise<unknown>) => {
    const version = await save();
    if (!version) return;
    const done = !then || await attempt(() => then(version));
    if (fresh) go('apps', app.slug, 'policies', version); else if (done) refresh(); // what is saved has its own page, also if it could not be submitted
  };
  const step = (name: string, done: string) => act(() => api('POST', path + '/' + n + '/' + name), done);
  const publish = () => sureThen(v.state === 'published' ? tr`Return to version ${n}?` : tr`Publish version ${n}?`, tr`From now on it decides every request about ${app.name}. You can return to an older version at any time.`, tr`Publish`, () => api('POST', path + '/' + n + '/activate'), tr`Version ${n} is active.`);
  const discard = async () => { if (await sure(v.state === 'draft' ? tr`Discard version ${n}?` : tr`Reject version ${n}?`, tr`It is deleted and cannot be brought back.`, v.state === 'draft' ? tr`Discard` : tr`Reject`, () => api('DELETE', path + '/' + n))) { now.current = false; go('apps', app.slug, 'policies'); } };

  const f = found?.f, bad = new Map(f?.problems.filter(x => x.line).map(x => [x.line!, x.message]));
  const tabs = (Object.keys(names) as Tab[]).filter(k => k !== 'schema' || f?.schema);
  const next = (ev: KeyboardEvent) => { const i = tabs.indexOf(tab) + ({ ArrowRight: 1, ArrowLeft: -1 }[ev.key] ?? 0) * (rtl ? -1 : 1); if (ev.key.startsWith('Arrow') && tabs[i]) { show(tabs[i]); (ev.currentTarget.parentElement!.children[i] as HTMLElement).focus(); } };
  const editor = (k: 'policies' | 'model' | 'scenarios', language: Language) => <Editor key={k} label={names[k]} value={texts[k]} change={x => set({ ...texts, [k]: x })} language={language} readOnly={!editing} bad={k === 'policies' ? bad : undefined} model={k === 'policies' ? known.current : undefined} />;
  return <>
    <Head name={fresh ? tr`New version` : tr`Version ${n}`} title={fresh ? tr`New version` : tr`Version ${n}`} up={up} state={<>{!fresh && <Badge v={v} />}{v.approved_by && <Tag>{tr`Approved by`}{' '}<Party of={v.approved_by} /></Tag>}{dirty && <Tag tone="warn">{tr`Not saved`}</Tag>}</>}>
      {editing && <><Button disabled={!dirty && !fresh} onClick={() => saveThen()}>{tr`Save draft`}</Button><Button tone="primary" onClick={() => saveThen(x => api('POST', path + '/' + x + '/submit'))}>{tr`Submit for review`}</Button></>}
      {v.state === 'review' && !fresh && may('policies.approve') && !v.approved_by && <Button onClick={() => step('approve', tr`The version is approved.`)}>{tr`Approve`}</Button>}
      {!draft && !v.active && may('policies.publish') && <Button tone="primary" onClick={publish}>{v.state === 'published' ? tr`Return to this version` : tr`Publish`}</Button>}
      {!fresh && ['draft', 'review'].includes(v.state) && write && <Menu label={tr`More actions for the version`} items={[{ name: v.state === 'draft' ? tr`Discard` : tr`Reject`, icon: 'trash', danger: true, run: discard }]} />}</Head>
    <Stages v={fresh ? undefined : v} fourEyes={!!app.settings.four_eyes} />
    <div className="field change-note"><label htmlFor="note">{tr`What changed and why`}</label><input id="note" placeholder={tr`For whoever reviews it`} value={texts.note} maxLength={500} disabled={!editing} onChange={ev => set({ ...texts, note: ev.target.value })} /></div>
    <div className="studio">
      <div>
        <div className="bar"><div className="tabs" role="tablist" aria-label={tr`Parts of the version`}>{tabs.map(k => <button key={k} type="button" role="tab" className="tab" aria-selected={k === tab} tabIndex={k === tab ? 0 : -1} onClick={() => show(k)} onKeyDown={next}>{names[k]}{k === 'policies' && bad.size > 0 && <span className="count bad">{bad.size}</span>}</button>)}</div>
          {editing && tab === 'policies' && <select aria-label={tr`Insert an example`} value="" onChange={ev => { const s = snippets[Number(ev.target.value)]; if (s) set({ ...texts, policies: texts.policies.trimEnd() + '\n' + s[1] }); }}><option value="">{tr`Insert example …`}</option>{snippets.map(([t], i) => <option key={t} value={i}>{t}</option>)}</select>}</div>
        {tab === 'policies' ? editor('policies', 'cedar') : tab === 'model' ? editor('model', 'json') : tab === 'scenarios' ? editor('scenarios', 'json') : <Copyable text={f!.schema} label={tr`Cedar schema`} />}
        <p className="small">{tab === 'policies' ? <>{tr`Policies are written in ${<Out href="https://docs.cedarpolicy.com/">{tr`Cedar`}</Out>}. Press Ctrl+Space for suggestions.`}</> : tab === 'schema' ? tr`Made from the model. Cedar checks the types in your policies against it.` : <Out href={docs + 'authorization/README.md'}>{tr`How the model and scenarios are written`}</Out>}</p>
      </div>
      <section aria-label={tr`Result of the check`} aria-busy={undefined}><h2>{tr`Check`}{' '}{checking && <span className="small">{tr`running …`}</span>}</h2><div aria-live="polite">{found && <Result found={found} />}</div></section>
    </div>
    {!fresh && <Before key={saved.policies + saved.model + saved.scenarios} app={app} path={path} v={v} others={all.filter(x => x.version !== n)} may={may} dirty={dirty} />}
  </>;
}

/** How far a version has come. */
function Stages({ v, fourEyes }: { v?: Raw; fourEyes: boolean }) {
  const at = !v || v.state === 'draft' ? 0 : v.state === 'review' ? v.approved_by || !fourEyes ? 2 : 1 : 3;
  const list = [tr`Draft`, fourEyes ? tr`Review by someone else` : tr`Review`, tr`Ready to publish`, v && v.state === 'published' && !v.active ? tr`Replaced` : tr`Published`];
  return <ol className="stages" aria-label={tr`How far this version has come`}>{list.map((x, i) => <li key={x} className={i < at ? 'past' : undefined} aria-current={i === at ? 'step' : undefined}>{x}</li>)}</ol>;
}

function Result({ found: { f, broken } }: { found: { f?: Findings; broken?: string } }) {
  if (!f) return <p className="error">{broken}</p>;
  const passed = f.outcomes.filter(o => o.passed).length;
  return <>
    {f.ok ? <p className="notice">{trn(f.outcomes.length, 'No problems found. {0} of # scenario pass.', 'No problems found. {0} of # scenarios pass.', passed)}</p> : <p className="error">{tr`This version cannot be submitted yet.`}</p>}
    {f.problems.length > 0 && <ul className="problems">{f.problems.map((x, i) => <li key={i}>{x.policy && <><code>{x.policy}</code> </>}{x.line && <strong>{tr`line ${x.line}:`}{' '}</strong>}{x.message}</li>)}</ul>}
    {f.outcomes.length > 0 && <><h3>{tr`Scenarios`}</h3>{[f.outcomes.filter(o => !o.passed), f.outcomes.filter(o => o.passed)].map((l, i) => { const list = l.map(o => <More key={o.name} open={!o.passed} label={<><Tag tone={o.passed ? 'good' : 'bad'}>{o.passed ? tr`Passed` : tr`Failed`}</Tag> {o.name}</>}>{o.problem && <p>{o.problem}</p>}<Decision d={o.decision} /></More>); return i && l.length > 8 ? <More key={i} label={tr`${l.length} passed`}><div className="tall">{list}</div></More> : list; })}</>}
    {f.hints.length > 0 && <More label={trn(f.hints.length, '# hint', '# hints')}><ul>{f.hints.map((x, i) => <li key={i}>{x.policy && <><code>{x.policy}</code> </>}{x.message}</li>)}</ul></More>}
    {f.policies.length > 0 && <><h3>{tr`What the policies say`}</h3>{f.policies.map(x => <PolicyCard key={x.id} of={x} />)}</>}
  </>;
}
const PolicyCard = ({ of: x }: { of: PolicyInfo }) => <More label={<><Tag tone={x.effect === 'permit' ? 'good' : 'bad'}>{word(x.effect)}</Tag> {x.id}{x.everybody && <> <Tag tone="warn">{tr`For everybody`}</Tag></>}</>}>
  {x.everybody && <p>{tr`${<strong>{tr`This lets in everybody who meets its conditions, related to the object or not.`}</strong>} For people who have access anyway, write ${<code>context.sys.granted</code>} first in the condition. To ask more of them, for example a second factor, use a ${<code>forbid</code>}.`}</p>}
  <p>{x.description || tr`No description. Add @description("…") above the policy.`}</p>{x.message && <p className="small">{tr`The person is told: ${x.message}`}</p>}
  {x.reads && x.reads.length > 0 && <p>{tr`Reads`}{' '}<Tags of={x.reads} /></p>}{x.obligations && x.obligations.length > 0 && <><p>{tr`Conditions:`}</p><Conditions of={x.obligations} /></>}</More>;

// ------------------------------------------------------------------ before publishing

function Before({ app, path, v, others, may, dirty }: { app: App; path: string; v: Version; others: Raw[]; may: May; dirty: boolean }) {
  const [out, show] = useState<ReactNode>(null), active = others.find(x => x.active);
  const ask = may('decisions.explain') && !v.active;
  if (!others.length && !ask) return null;
  const compare = (n: string) => attempt(async () => show(n ? <Difference d={await get(path + '/' + v.version + '/compare', { with: n })} with={n} /> : null));
  return <Panel title={v.active ? tr`Compare` : tr`Before you publish`} note={dirty ? tr`These use the version as it was last saved.` : undefined}>
    <Row>{others.length > 0 && <select aria-label={tr`Compare with`} defaultValue="" onChange={ev => compare(ev.target.value)}><option value="">{tr`Compare with …`}</option>{others.map(x => <option key={x.version} value={x.version}>{x.active ? tr`version ${x.version} (active)` : tr`version ${x.version}`}</option>)}</select>}
      {ask && <Button onClick={() => attempt(async () => show(<Effect i={await get(path + '/' + v.version + '/impact')} />))}>{tr`Test against recorded requests`}</Button>}
      {ask && active && <Button onClick={() => show(<TryVersion app={app} version={v.version} model={v.model} />)}>{tr`Try a request`}</Button>}</Row>
    <div aria-live="polite">{out}</div>
  </Panel>;
}

const Lines = ({ of }: { of: [' ' | '-' | '+', string][] }) => <pre className="diff" tabIndex={0}>{of.map(([s, l], i) => <span key={i} className={s === '+' ? 'diff-add' : s === '-' ? 'diff-del' : undefined}>{s} {l}{'\n'}</span>)}</pre>;
const each = (l: PolicyInfo[], sign: '+' | '-') => l.map(x => <Lines key={x.id} of={x.text.split('\n').map(t => [sign, t])} />);
function Difference({ d, with: n }: { d: Diff; with: string }) {
  if (!d.added?.length && !d.removed?.length && !d.changed?.length && !d.model?.length) return <Empty>{tr`There is no difference to version ${n}.`}</Empty>;
  return <>
    {d.model?.length > 0 && <><h3>{tr`Model`}</h3><ul>{(d.model as string[]).map(x => <li key={x}>{x}</li>)}</ul></>}
    {d.added?.length > 0 && <><h3>{tr`New policies`}</h3>{each(d.added as PolicyInfo[], '+')}</>}
    {d.removed?.length > 0 && <><h3>{tr`Removed policies`}</h3>{each(d.removed as PolicyInfo[], '-')}</>}
    {d.changed?.length > 0 && <><h3>{tr`Changed policies`}</h3>{(d.changed as PolicyInfo[][]).map(([a, b]) => <Lines key={a!.id} of={lines(a!.text, b!.text)} />)}</>}
  </>;
}
const Effect = ({ i }: { i: Impact }) => <>
  <p className={i.changes.length ? 'warning' : 'notice'}>{trn(i.compared, '# recorded request was evaluated again. {0} would get a different answer.{1}', '# recorded requests were evaluated again. {0} would get a different answer.{1}', i.changes.length, i.skipped ? ' ' + tr`${i.skipped} could not be compared.` : '')}</p>{i.note && <p className="small">{i.note}</p>}
  {i.misfits > 0 && <><p className="warning">{trn(i.misfits, '# stored relationship does not fit the model of this version. It is kept, and still counts if the model knows its relation.', '# stored relationships do not fit the model of this version. They are kept, and still count if the model knows their relation.')}</p><ul>{i.examples?.map(t => <li key={tuple(t)}><code>{tuple(t)}</code></li>)}</ul></>}
  {i.changes.length > 0 && <Table name={tr`Changes`} rows={i.changes} cols={[[tr`Person or service`, c => <Party of={refOf(c.principal) ? c.principal : 'user:' + c.principal} />], [tr`Action`, c => plain(c.action)], [tr`Object`, c => refOf(c.resource) ? <Thing of={refOf(c.resource)!} /> : c.resource], [tr`Now`, c => <State of={c.before} />], [tr`With this version`, c => <State of={c.after} />], [tr`Reason`, c => reasonOf(c.reason)]]} />}</>;
