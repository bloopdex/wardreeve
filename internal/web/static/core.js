// What all pages of the console share. Text from the server reaches the page only as text nodes and
// attributes set here; the browser refuses anything else (Trusted Types).

export const base = document.body.dataset.base;
export let me = null;
export const setMe = v => { me = v; };

/** Makes an element. Properties beginning with "on" are listeners; false and null leave one out. */
export function h(tag, props, ...children) {
  const e = props?.svg || ['svg', 'g', 'path', 'rect', 'text', 'defs', 'marker'].includes(tag) ? document.createElementNS('http://www.w3.org/2000/svg', tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(props ?? {})) {
    if (v === false || v === null || v === undefined || k === 'svg') continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'hidden' || k === 'selected') e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...children.flat(9).filter(c => c !== null && c !== undefined && c !== false));
  return e;
}

/** Joins the parts of an address inside the console. */
export const at = (...parts) => '#' + parts.map(p => encodeURIComponent(p)).join('/');
export const link = (text, ...parts) => h('a', { href: at(...parts) }, text);
const e = encodeURIComponent;
/** Fills an API path: p`users/${id}`. */
export const p = (s, ...v) => s.reduce((a, x, i) => a + e(v[i - 1]) + x);

export class Problem extends Error {
  constructor(status, body) {
    super(body.detail || body.title || 'The server answered with status ' + status + '.');
    Object.assign(this, { status, code: body.code, findings: body.findings, required: body.required });
  }
}

/** A mistake of the person or a refusal, in contrast to a fault in the program. */
export const wrong = detail => new Problem(0, { detail });

/** Goes to the sign-in pages and comes back to this place. */
export function signIn(level) {
  location.href = base + '/login?to=' + e(location.hash.slice(1) || 'account') + (level ? '&level=' + level : '');
}

/** Sends a request of the API. query is an object; empty values are left out. */
export async function api(method, path, body, query) {
  const q = new URLSearchParams(Object.entries(query ?? {}).filter(([, v]) => v !== '' && v !== undefined && v !== null && v !== false));
  let r;
  try {
    r = await fetch(base + '/api/v1/' + path + (q.size ? '?' + q : ''), {
      method, headers: { 'X-Requested-With': 'fetch', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Problem(0, { detail: 'The server cannot be reached. Check your connection and try again.' });
  }
  const text = await r.text();
  let v = null;
  try { v = text ? JSON.parse(text) : null; } catch { v = {}; }
  if (r.ok) return v;
  if (r.status === 401) signIn();
  throw new Problem(r.status, v ?? {});
}
/** What turns old into now as a JSON merge patch: null removes. */
export function change(old, now) {
  const plain = x => x && typeof x === 'object' && !Array.isArray(x), out = {};
  for (const k of Object.keys({ ...old, ...now })) {
    if (!(k in now)) out[k] = null;
    else if (plain(old?.[k]) && plain(now[k])) out[k] = change(old[k], now[k]);
    else out[k] = now[k];
  }
  return out;
}
export const get = (path, query) => api('GET', path, undefined, query);

const matches = (have, want) => {
  const [t, a] = want.split(':'), [ht, ha] = have.split(':');
  return (ht === '*' || ht === t) && (ha === '*' || ha === a);
};
/** Whether the person has a permission: anywhere, for the whole tenant, or on one object. The server
 *  decides; this only keeps useless buttons away. */
export function can(want, on) {
  return me.roles.some(r => r.permissions.some(x => matches(x, want)) && (!on || r.scope.type === 'tenant' || r.scope.type + ':' + r.scope.id === on));
}
export const canAll = want => can(want, 'tenant:');

// ------------------------------------------------------------------ words

const short = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
export const when = s => s ? h('time', { datetime: s, title: s }, short.format(new Date(s))) : h('span', { class: 'small' }, 'never');
export const tag = (text, tone) => h('span', { class: 'tag ' + (tone ?? '') }, text);
export const tone = s => ({ active: 'good', approved: 'good', allow: 'good', published: 'good', success: 'good', deny: 'bad', denied: 'bad', failure: 'bad', rejected: 'bad', suspended: 'bad', invited: 'warn', pending: 'warn', review: 'warn', indeterminate: 'warn' })[s];
export const code = text => h('code', {}, text);
export const node = n => n.type + ':' + n.id + (n.relation ? '#' + n.relation : '');
export const tuple = t => node(t.object) + '#' + t.relation + '@' + node(t.subject);
export const scopeText = s => s.type === 'tenant' ? 'everything' : s.type + ' ' + s.id;

export function toast(text, bad) {
  const x = h('p', { class: bad ? 'error' : 'notice' }, text);
  document.getElementById('toast').append(x);
  setTimeout(() => x.remove(), bad ? 12000 : 5000);
}

/** Runs what a button does, and says what went wrong. */
export async function attempt(fn, done) {
  try {
    const v = await fn();
    if (done) toast(done);
    return v ?? true;
  } catch (x) {
    if (x.code === 'step_up_required') await stepUp(x);
    else toast(x.message, true);
    if (!(x instanceof Problem)) console.error(x);
    return undefined;
  }
}

export function stepUp(x) {
  return dialog({ title: 'Confirm that it is you', text: x.message + ' You come back to this page afterwards.', submit: 'Sign in again', run: () => { signIn(x.required?.length ? 2 : 0); return new Promise(() => {}); } });
}

// ------------------------------------------------------------------ dialogs and forms

let ids = 0;

/**
 * Makes the fields of a form. A field has a name, a label and maybe type, value, help, options,
 * required, placeholder. Types: text (default), email, password, number, textarea, code, lines (a list,
 * one per line), json, select, check, checks (several of options), when (a date and time), user, group.
 */
export function fields(list) {
  const parts = list.filter(Boolean).map(f => {
    const id = 'f' + ++ids, help = f.help && h('p', { class: 'small', id: id + 'h' }, f.help);
    const common = { id, name: f.name, required: f.required, 'aria-describedby': help && id + 'h', placeholder: f.placeholder, autocomplete: f.autocomplete ?? 'off', spellcheck: f.type ? 'false' : null, maxlength: f.max };
    let input, read;
    switch (f.type) {
      case 'check':
        input = h('input', { ...common, type: 'checkbox', checked: !!f.value });
        return { f, read: () => input.checked, el: [h('label', { class: 'check', for: id }, input, f.label), help] };
      case 'checks': {
        const boxes = f.options.map(o => ({ o, i: h('input', { type: 'checkbox', checked: (f.value ?? []).includes(o.value ?? o) }) }));
        return { f, read: () => boxes.filter(b => b.i.checked).map(b => b.o.value ?? b.o), el: h('fieldset', { 'aria-describedby': help && id + 'h' }, h('legend', {}, f.label), help, boxes.map(b => h('label', { class: 'check' }, b.i, h('span', {}, b.o.label ?? b.o)))) };
      }
      case 'select':
        input = h('select', common, f.options.map(o => h('option', { value: o.value ?? o, selected: (o.value ?? o) === (f.value ?? '') }, o.label ?? o)));
        break;
      case 'textarea': case 'code': case 'json': case 'lines':
        input = h('textarea', { ...common, rows: f.rows ?? (f.type === 'lines' ? 3 : 6), class: f.type === 'textarea' ? null : 'code-text' });
        input.value = f.type === 'json' ? (f.value === undefined ? '' : JSON.stringify(f.value, null, 2)) : f.type === 'lines' ? (f.value ?? []).join('\n') : f.value ?? '';
        if (f.type === 'lines') read = () => input.value.split('\n').map(s => s.trim()).filter(Boolean);
        if (f.type === 'json') read = () => {
          if (!input.value.trim()) return f.empty;
          try { return JSON.parse(input.value); } catch (x) { throw wrong(f.label + ' is not JSON: ' + x.message); }
        };
        break;
      case 'number':
        input = h('input', { ...common, type: 'number', min: f.min ?? 0, value: f.value ?? '' });
        read = () => input.value === '' ? 0 : Number(input.value);
        break;
      case 'when':
        input = h('input', { ...common, type: 'datetime-local' });
        if (f.value) input.value = new Date(new Date(f.value).getTime() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16);
        read = () => input.value ? new Date(input.value).toISOString() : undefined;
        break;
      case 'user': case 'group':
        return { f, ...picker(f, common, help) };
      default:
        input = h('input', { ...common, type: f.type ?? 'text', value: f.value ?? '' });
        read = f.type === 'password' ? null : () => input.value.trim();
    }
    return { f, read: read ?? (() => input.value), el: [h('label', { for: id }, f.label), input, help], input };
  });
  return {
    el: parts.map(x => x.el),
    async read() {
      const v = {};
      for (const x of parts) v[x.f.name] = await x.read();
      return v;
    },
    input: name => parts.find(x => x.f.name === name)?.input,
  };
}

/** A field in which one types a name and gets an ID. */
function picker(f, common, help) {
  const users = f.type === 'user', list = h('datalist', { id: common.id + 'l' });
  const input = h('input', { ...common, value: f.value ?? '', list: common.id + 'l', autocapitalize: 'none' });
  const path = users ? 'users' : 'groups', name = x => users ? x.username : x.name;
  let timer, known = [];
  const search = async () => { known = (await get(path, { search: input.value.trim(), limit: 20, ...(f.query ?? {}) })).items; list.replaceChildren(...known.map(x => h('option', { value: name(x) }, users ? [x.name, x.email].filter(Boolean).join(', ') : x.kind))); };
  input.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => search().catch(() => {}), 200); });
  return {
    input, el: [h('label', { for: common.id }, f.label), input, list, help],
    async read() {
      const v = input.value.trim();
      if (!v) return undefined;
      if (/^[0-9a-f]{8}-[0-9a-f-]{27}$/.test(v)) return v;
      const hit = () => known.find(x => name(x).toLowerCase() === v.toLowerCase() || users && x.email?.toLowerCase() === v.toLowerCase());
      if (!hit()) await search();
      if (!hit()) throw wrong('There is no ' + f.type + ' “' + v + '”.');
      return hit().id;
    },
  };
}

/**
 * Shows a dialog with text and fields. run gets the values; when it succeeds the dialog closes and
 * its result is returned, otherwise the reason is shown inside. Closing it returns undefined.
 */
export function dialog({ title, text, form, submit = 'Save', danger, run, body, wide }) {
  return new Promise(done => {
    const f = fields(form ?? []), problem = h('p', { class: 'error', role: 'alert', hidden: true });
    const go = h('button', { class: danger ? 'danger' : 'primary' }, submit);
    let result;
    const d = h('dialog', { 'aria-labelledby': 'dt' + ++ids, class: wide ? 'wide-dialog' : null, onclose: () => { d.remove(); done(result); } },
      h('form', { onsubmit: async ev => {
        ev.preventDefault();
        go.disabled = true;
        problem.hidden = true;
        try {
          result = await run?.(await f.read()) ?? true;
          d.close();
        } catch (x) {
          if (x.code === 'step_up_required') { d.close(); await stepUp(x); return; }
          problem.textContent = x.message;
          problem.hidden = false;
          problem.scrollIntoView({ block: 'nearest' });
          if (!(x instanceof Problem)) console.error(x);
        } finally { go.disabled = false; }
      } },
      h('h2', { id: 'dt' + ids }, title), text && h('p', {}, text), problem, body, f.el,
      h('div', { class: 'answer' }, submit !== 'Close' && h('button', { type: 'button', onclick: () => d.close() }, 'Cancel'), go)));
    document.body.append(d);
    d.showModal();
    d.querySelector('input:not([type=hidden]),select,textarea')?.focus();
  });
}

/** Asks before something that cannot be undone, and does it. */
export const sure = (title, text, submit, run) => dialog({ title, text, submit, danger: true, run });

/** Shows a secret that is not shown again. */
export function reveal(title, text, secret) {
  const box = h('pre', { tabindex: 0 }, Array.isArray(secret) ? secret.join('\n') : secret);
  return dialog({ title, text, submit: 'Close', body: [box, h('p', {}, h('button', { type: 'button', onclick: async ev => {
    try { await navigator.clipboard.writeText(box.textContent); ev.target.textContent = 'Copied'; } catch { getSelection().selectAllChildren(box); }
  } }, 'Copy'))] });
}

// ------------------------------------------------------------------ pages

export const button = (text, onclick, cls) => h('button', { type: 'button', onclick, class: cls }, text);
export const head = (title, ...actions) => h('div', { class: 'head' }, h('h1', {}, title), actions);
export const panel = (title, ...children) => h('section', { class: 'panel' }, title && h('h2', {}, title), children);
export const empty = text => h('p', { class: 'empty' }, text);
export const tabs = (list, now) => h('nav', { class: 'tabs', 'aria-label': 'Parts' }, list.filter(Boolean).map(([text, ...to]) => h('a', { href: at(...to), 'aria-current': to.at(-1) === now ? 'page' : null }, text)));
export const facts = list => h('dl', {}, list.filter(Boolean).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v ?? '–')]));

/** A table. cols are [heading, cell of a row]. */
export function table(cols, rows, none = 'Nothing here yet.', caption) {
  if (!rows.length) return empty(none);
  return h('div', { class: 'scroll', tabindex: 0, role: 'region', 'aria-label': caption ?? 'Table' }, h('table', {}, h('thead', {}, h('tr', {}, cols.map(([t]) => h('th', { scope: 'col' }, t || h('span', { class: 'sr' }, 'More'))))), h('tbody', {}, rows.map(r => row(cols, r)))));
}
const row = (cols, r) => h('tr', {}, cols.map(([, cell]) => h('td', {}, cell(r))));

/** A table that loads further rows on demand. */
export async function pages(path, query, cols, none, caption) {
  const first = await get(path, query), el = h('div', {}, table(cols, first.items, none, caption));
  let next = first.next;
  if (next) {
    const more = button('Show more', () => attempt(async () => {
      const r = await get(path, { ...query, after: next });
      el.querySelector('tbody').append(...r.items.map(x => row(cols, x)));
      next = r.next;
      if (!next) more.remove();
    }));
    el.append(more);
  }
  return el;
}

/** A search field that writes into the address, so that going back works. */
export function filter(label, value, ...to) {
  const input = h('input', { type: 'search', 'aria-label': label, placeholder: label, value: value ?? '', maxlength: 200 });
  return h('form', { class: 'row', role: 'search', onsubmit: ev => { ev.preventDefault(); location.hash = at(...to, input.value.trim()); } }, input, h('button', {}, 'Search'));
}

export const refresh = () => dispatchEvent(new HashChangeEvent('hashchange'));
