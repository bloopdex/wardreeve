// What the console knows without showing anything: addresses, requests, rights, and small stores.
import { useEffect, useState, useSyncExternalStore } from 'react';
import type { Me, Names, Ref } from './schema';
import { Problem, grants, nameKey } from './pure.ts';
import { lang, tr } from './i18n.ts';
export * from './pure.ts';

export const base = document.body.dataset.base!;
export const tenant = document.body.dataset.tenant!;
/** Whether this is the account page for everybody, and not the console. */
export const hosted = document.body.dataset.app === 'account';
/** The address of the tenant, as tokens name it. */
export const issuer = base;

/** A value that components can watch. */
export class Store<T> {
  #subs = new Set<() => void>();
  constructor(public now: T) {}
  set(v: T) { this.now = v; for (const f of this.#subs) f(); }
  #on = (f: () => void) => { this.#subs.add(f); return () => { this.#subs.delete(f); }; };
  use = () => useSyncExternalStore(this.#on, () => this.now);
}

// ------------------------------------------------------------------ addresses

/** Joins the parts of an address inside the console. */
export const at = (...parts: (string | number)[]) => '#' + parts.map(encodeURIComponent).join('/');
export const go = (...parts: (string | number)[]) => { location.hash = at(...parts); };
/** Fills an API path: p`users/${id}`. */
export const p = (s: TemplateStringsArray, ...v: (string | number)[]) => s.reduce((a, x, i) => a + encodeURIComponent(v[i - 1]!) + x);

/** A page with text that is not saved puts a question here; the console asks it before it goes elsewhere. */
export const unsaved: { ask?: () => Promise<unknown> } = {};

export function route(): string[] {
  let s = location.hash.slice(1);
  try {
    if (/^[^/]*%2F/i.test(s)) s = decodeURIComponent(s); // the sign-in pages escape the whole address
    return s.split('/').map(decodeURIComponent).filter((x, i, all) => x || i < all.length - 1);
  } catch { return ['?']; } // not an address of ours
}

/** Reads everything in another language from now on: this browser, and the account wherever it signs in. */
export async function speak(language: string) {
  await api('PATCH', 'me', { language });
  await fetch(base + '/language', { method: 'POST', body: new URLSearchParams({ language, back: '/brand.css' }) });
  location.reload();
}

/** Goes to the sign-in pages and comes back to this place. */
export function signIn(level?: number) {
  location.href = base + '/login?to=' + encodeURIComponent(location.hash.slice(1)) + (hosted ? '&at=account' : '') + (level ? '&level=' + level : '');
}

// ------------------------------------------------------------------ requests

type Query = Record<string, string | number | boolean | undefined | null>;

/** The ETags of what was read. */
const seen = new WeakMap<object, string>();

async function send(method: string, path: string, body?: unknown, query?: Query, was?: object): Promise<Response> {
  const tag = was && seen.get(was);
  const q = new URLSearchParams(Object.entries(query ?? {}).filter(([, v]) => v !== '' && v !== undefined && v !== null && v !== false).map(([k, v]) => [k, String(v)]));
  let r;
  try {
    r = await fetch(base + '/api/v1/' + path + (q.size ? '?' + q : ''), {
      method, headers: { 'X-Requested-With': 'fetch', 'Accept-Language': lang, ...(tag && { 'If-Match': tag }), ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Problem(0, { detail: tr`The server cannot be reached. Check your connection and try again.` });
  }
  if (r.ok) return r;
  if (r.status === 401) signIn();
  let v = {};
  try { v = await r.json(); } catch { /* not from our server, such as a proxy's page */ }
  throw new Problem(r.status, v);
}

/** Sends a request of the API. query is an object; empty values are left out. was is what the person saw, as it was
 *  read from the same address: if somebody has changed it since, the server refuses. */
export async function api<T = any>(method: string, path: string, body?: unknown, query?: Query, was?: object): Promise<T> {
  const r = await send(method, path, body, query, was), text = await r.text(), tag = r.headers.get('ETag');
  const v = text ? JSON.parse(text) : null;
  if (tag && v && typeof v === 'object') seen.set(v, tag);
  if (v?.names && !Array.isArray(v.names)) learn(v.names);
  return v as T;
}
export const get = <T = any>(path: string, query?: Query) => api<T>('GET', path, undefined, query);

/** Saves what the server sends as a file. */
export async function download(path: string, name: string, query?: Query) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(await (await send('GET', path, undefined, query)).blob());
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}

// ------------------------------------------------------------------ who is here, and what they may

export const whoami = new Store<Me | null>(null);
/** The person, on pages: these are shown only once the person is known. */
export const me = () => whoami.now!;

/** Whether the person has a permission: anywhere, or on one object. The server decides; this only
 *  keeps useless buttons away. */
export const can = (want: string, on?: string) => me().roles.some(r => r.permissions.some(x => grants(x, want)) && (!on || r.scope.type === 'tenant' || r.scope.type + ':' + r.scope.id === on));
/** Whether the person has it for the whole tenant. */
export const canAll = (want: string) => can(want, 'tenant:');

// ------------------------------------------------------------------ loading

export const rounds = new Store(0);
/** Loads again whatever is on the screen. */
export const refresh = () => rounds.set(rounds.now + 1);
/** How many requests for the screen are on their way. */
export const busy = new Store(0);

export type Loaded<T> = { data: T; error?: undefined } | { data?: undefined; error?: Error };
/** Loads something for a page. While the same thing is loaded again, the old stays. */
export function useData<T>(load: () => Promise<T>, ...deps: unknown[]): Loaded<T> {
  const round = rounds.use(), key = JSON.stringify(deps);
  const [s, set] = useState<{ key: string; data?: T; error?: Error }>({ key: '' });
  useEffect(() => {
    let wanted = true;
    const over = () => { if (wanted) busy.set(busy.now - 1); wanted = false; }; // also when nobody waits for it any more
    busy.set(busy.now + 1);
    load().then(data => { if (wanted) set({ key, data }); }, error => { if (wanted) set({ key, error }); }).finally(over);
    return over;
  }, [key, round]);
  return s.key === key ? s as Loaded<T> : {};
}

export type Paged<T> = { items: T[]; next?: string };

// ------------------------------------------------------------------ names

// What is called what, by nameKey: from answers that bring names along, or asked for together.
const known = new Map<string, { name: string | null; round: number; /** Nobody could say. */ unsure?: boolean }>(), news = new Store(0);
let wanted = new Map<string, Ref>();
function learn(names: Record<string, string>, asked: string[] = []) {
  for (const k of asked) if (!(k in names)) known.set(k, { name: null, round: rounds.now });
  for (const [k, name] of Object.entries(names)) known.set(k, { name, round: rounds.now });
  news.set(news.now + 1);
}
async function ask() {
  const refs = [...wanted.values()], keys = [...wanted.keys()];
  wanted = new Map();
  busy.set(busy.now + 1);
  try {
    for (let i = 0; i < refs.length; i += 1000) learn((await api<Names>('POST', 'names', { refs: refs.slice(i, i + 1000) })).names, keys.slice(i, i + 1000));
  } catch { // then things go without a name, or keep the one they had
    for (const k of keys) if (known.get(k)?.round !== rounds.now) known.set(k, { name: known.get(k)?.name ?? null, round: rounds.now, unsure: true });
    news.set(news.now + 1);
  }
  busy.set(busy.now - 1);
}
/** The name of something: undefined while it is being asked for, null if there is none or one may not know it. */
export function useName(r?: Ref | null): string | null | undefined {
  const key = r && r.id !== '*' ? nameKey(r) : '', round = rounds.use();
  news.use();
  useEffect(() => {
    if (!key || known.get(key)?.round === round) return;
    if (!wanted.size) setTimeout(ask);
    wanted.set(key, { type: r!.type, id: r!.id });
  }, [key, round]);
  return key ? known.get(key)?.name : null;
}

/** Whether the server was asked for the name of something and knows none. */
export const unnamed = (r: Ref) => { const x = known.get(nameKey(r)); return x?.name === null && !x.unsure; };

/** Whether identifiers and raw data are shown. It is meant for developers, and forgotten with the window. */
export const technical = new Store(false);

/** A moment as an input of the type datetime-local wants it. */
export const local = (d: string | Date) => { const t = new Date(d); return new Date(t.getTime() - t.getTimezoneOffset() * 60000).toISOString().slice(0, 16); };
