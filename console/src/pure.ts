// What needs no browser, and is tested without one.
import type { FederationSettings, Obligation, Offer, Path, Ref, Node as Subject, Tuple } from './schema';
import type { Model } from './types';
import { comma, lang, locale, tr, trn } from './i18n.ts';

export class Problem extends Error {
  status: number;
  code?: string;
  required?: Obligation[];
  constructor(status: number, body: { detail?: string; title?: string; code?: string; required?: Obligation[] }) {
    super(body.detail || body.title || tr`The server answered with status ${status}.`);
    this.status = status;
    this.code = body.code;
    this.required = body.required;
  }
}
/** A mistake of the person or a refusal, in contrast to a fault in the program. */
export const wrong = (detail: string) => new Problem(0, { detail });

/** An account to import, as the API takes it. */
export type Newcomer = { username: string; [k: string]: unknown };
/** The cells of a table that was saved as CSV. */
function cells(text: string): { line: number; row: string[] }[] {
  const head = text.split('\n', 1)[0]!, by = head.split(';').length > head.split(',').length ? ';' : ',', out: { line: number; row: string[] }[] = [];
  let row: string[] = [], cell = '', quoted = false, line = 1, begun = 1;
  const end = () => { row.push(cell); cell = ''; }, over = () => { end(); if (row.length > 1 || row[0]) out.push({ line: begun, row }); row = []; begun = line; };
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '\n') line++;
    if (quoted) { if (c !== '"') cell += c; else if (text[i + 1] === '"') { cell += c; i++; } else quoted = false; }
    else if (c === '"' && !cell) quoted = true;
    else if (c === by) end();
    else if (c === '\n') over();
    else if (c !== '\r') cell += c;
  }
  if (quoted) throw wrong(tr`A quotation mark that opens after line ${begun} is never closed.`);
  over();
  return out;
}
/** Reads accounts from CSV with a line of names, a JSON array, or JSON objects line by line, as “wardreeve user import” does. */
export function newcomers(text: string): Newcomer[] {
  text = text.replace(/^\uFEFF/, '').trim();
  let out: any[];
  if (text[0] === '[' || text[0] === '{') {
    try { out = text[0] === '[' ? JSON.parse(text) : text.split('\n').filter(x => x.trim()).map(x => JSON.parse(x)); } catch (x) { throw wrong(tr`This is not valid JSON: ${(x as Error).message}`); }
  } else {
    const [head, ...rest] = cells(text), names = head?.row.map(x => x.trim()) ?? [];
    if (!names.includes('username')) throw wrong(tr`The first line must name the columns, and one of them must be username.`);
    out = rest.map(({ line, row }) => {
      if (row.length !== names.length) throw wrong(tr`Line ${line} has not as many cells as there are columns: ${row.length} instead of ${names.length}.`);
      const u: any = {};
      row.forEach((v, i) => {
        const k = names[i]!;
        if (!v) return;
        if (k.startsWith('attributes.')) (u.attributes ??= {})[k.slice(11)] = v;
        else if (!['email_verified', 'phone_verified', 'must_change'].includes(k)) u[k] = v;
        else if (/^(true|false|1|0)$/i.test(v)) u[k] = /^(true|1)$/i.test(v);
        else throw wrong(tr`Line ${line}: ${k} is true or false.`);
      });
      return u;
    });
  }
  if (!out.length) throw wrong(tr`There is nobody in it.`);
  return out;
}

/** What turns old into now as a JSON merge patch: null removes. */
export function change(old: any, now: any): any {
  const plain = (x: any) => x && typeof x === 'object' && !Array.isArray(x), out: any = {};
  for (const k of Object.keys({ ...old, ...now })) {
    if (now?.[k] === undefined) out[k] = null;
    else if (plain(old?.[k]) && plain(now[k])) out[k] = change(old[k], now[k]);
    else out[k] = now[k];
  }
  return out;
}

export const node = (n: Subject | Ref) => n.type + ':' + n.id + ('relation' in n && n.relation ? '#' + n.relation : '');
export const tuple = (t: Tuple) => node(t.object) + '#' + t.relation + '@' + node(t.subject);
export function readNode(s: string): Subject {
  const m = /^([^:]+):([^#]+)(?:#(.+))?$/.exec(s.trim());
  if (!m) throw wrong(tr`Write it as type:id or type:id#relation.`);
  return { type: m[1]!, id: m[2]!, ...(m[3] && { relation: m[3] }) };
}
export function readTuple(s: string): Tuple {
  const m = /^([^:]+):([^#]+)#([^@]+)@(.+)$/.exec(s.trim());
  if (!m) throw wrong(tr`Write a relationship as type:id#relation@type:id.`);
  return { object: { type: m[1]!, id: m[2]! }, relation: m[3]!, subject: readNode(m[4]!) };
}
export const words = (s: string) => s.replaceAll('_', ' ');

// ------------------------------------------------------------------ what things are called

/** An identifier as words: "read_all" becomes "Read all". */
export const plain = (s: string) => { const w = s.split(/[_.-]+/).filter(Boolean).join(' '); return w ? w[0]!.toUpperCase() + w.slice(1) : s; };
const own: Record<string, string> = { owner: tr`Owner`, admin: tr`Admin`, user_admin: tr`User admin`, auditor: tr`Auditor`, app_admin: tr`App admin`, app_user: tr`App user`, approver: tr`Approver`, group_admin: tr`Group admin`, group: tr`Group`, organization: tr`Organization`, department: tr`Department`, team: tr`Team`, member: tr`Member`, manager: tr`Manager`, permit: tr`Permit`, forbid: tr`Forbid` };
/** The same for what Wardreeve itself names, such as its roles and kinds of groups. */
export const word = (s: string) => own[s] ?? plain(s);
/** Applications name relations too, as they like. Only those of groups are ours. */
export const relationWord = (s: string) => s === 'member' || s === 'manager' ? word(s) : plain(s);
const kindWords: Record<string, string> = { user: tr`person`, group: tr`group`, role: tr`role`, client: tr`client`, application: tr`application`, webhook: tr`webhook`, session: tr`session`, tenant: tr`organization`, delegation: tr`delegation`, api_token: tr`API token`, connection: tr`identity provider`, sod_rule: tr`separation rule`, key: tr`signing key`, review: tr`access review`, request: tr`access request`, grant: tr`sign-in` };
/** A text of ours inside a sentence. Only in English is it surely small: German has large ones. */
export const lower = (s: string) => lang === 'en' ? s.toLowerCase() : s;
/** What kind of thing a type is: "docs.document" is a document. */
export const kindWord = (type: string) => kindWords[type] ?? plain(type.slice(type.indexOf('.') + 1)).toLowerCase();
export const some = (w: string) => lang !== 'en' ? w : (/^[aeiou]/.test(w) ? 'an ' : 'a ') + w; // others say it without, as each text is translated for that
/** Words that begin a line. */
export const capital = (s: string) => s && s[0]!.toLocaleUpperCase(locale) + s.slice(1);
/** What somebody is called. The account of a client has an ID for its username, and the client's name. */
export const called = (u: { username: string; name?: string; kind: string }) => u.kind === 'service' && u.name && /^client-[0-9a-f-]{36}$/.test(u.username) ? u.name : u.username;
export const isID = (s: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s) || /^[\w-]{30,}$/.test(s);
/** What to call something without a name. An ID that nobody can read is cut to what tells two of them apart. */
export function nameless(r: Ref, gone?: boolean): string {
  const w = kindWord(r.type);
  if (r.type === 'tenant') return tr`the whole organization`;
  if (r.id === '*') return r.type === 'user' ? tr`everybody who is signed in` : tr`every ${w}`;
  if (r.type.includes('.')) return isID(r.id) ? tr`Unnamed ${w} …${r.id.slice(-4)}` : plain(w) + ' ' + (r.id.length > 40 ? r.id.slice(0, 39) + '…' : r.id);
  return gone && ['user', 'group', 'client', 'role', 'application', 'connection', 'webhook', 'review'].includes(r.type) ? some(tr`deleted ${w}`) : some(w);
}
/** Whether one permission, which may have a *, gives another. */
export function grants(have: string, want: string): boolean {
  const [ht = '', ha] = have.split(':'), [t = '', a] = want.split(':');
  return (ha === '*' || ha === a) && (ht === '*' || ht === t || ht.endsWith('.*') && t.startsWith(ht.slice(0, -1)));
}
/** A short name for code out of what somebody typed. */
export const slug = (s: string) => s.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^[^a-z]+|-+$/g, '').slice(0, 60);
/** Under what names are kept: people and groups by their ID, all else by "type:id". */
export const nameKey = (r: Ref) => r.type === 'user' || r.type === 'group' ? r.id : r.type + ':' + r.id;
/** Text of the server that names things as type:id, in pieces. */
export function readable(s: string): (string | Ref)[] {
  const out: (string | Ref)[] = [];
  let last = 0;
  for (const m of s.matchAll(/(?<![\w./:])((?:user|group|tenant|application|client|role|session|request|delegation|connection|webhook|review|sod_rule|key|grant)|[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*):(\*|[\w-]+(?:[./:][\w-]+)*)/g)) {
    if (m.index > last) out.push(s.slice(last, m.index));
    out.push({ type: m[1]!, id: m[2]! });
    last = m.index + m[0].length;
  }
  if (last < s.length) out.push(s.slice(last));
  return out;
}

/** The next round number that is not below n. */
export function ceiling(n: number): number {
  if (n <= 4) return 4;
  const e = 10 ** Math.floor(Math.log10(n));
  return [1, 2, 4, 6, 8, 10].map(x => x * e).find(x => x >= n)!;
}

// ------------------------------------------------------------------ explanations

/** One after another, what leads from a person to an object, and by which relation. */
export function chain(path: Path): { node: string; by?: string }[] {
  const ts = path.via.map(readTuple);
  return ts.length ? [{ node: node(ts[0]!.subject) }, ...ts.map(t => ({ node: node(t.object), by: t.relation.replace(/^role\./, 'role ') }))] : [];
}
/** In what ways an access is not simply direct and lasting. */
export function kinds(path: Path, object: string): string[] {
  const out = [];
  if (path.via.length > 1) out.push(tr`through ${chain(path)[1]!.node.split(':')[0] === 'group' ? tr`a group` : tr`another object`}`);
  if (path.on !== object) out.push(path.on.startsWith('tenant:') ? tr`from the whole organization` : tr`inherited from above`);
  if (!out.length) out.push(tr`direct`);
  if (path.until) out.push(tr`temporary`);
  return out;
}

/** Lines of two texts: which stay, go and come. */
export function lines(a: string, b: string): [' ' | '-' | '+', string][] {
  const x = a.split('\n'), y = b.split('\n'), same: number[][] = Array.from({ length: x.length + 1 }, () => new Array(y.length + 1).fill(0));
  for (let i = x.length - 1; i >= 0; i--) for (let j = y.length - 1; j >= 0; j--) same[i]![j] = x[i] === y[j] ? same[i + 1]![j + 1]! + 1 : Math.max(same[i + 1]![j]!, same[i]![j + 1]!);
  const out: [' ' | '-' | '+', string][] = [];
  let i = 0, j = 0;
  while (i < x.length || j < y.length) {
    if (i < x.length && j < y.length && x[i] === y[j]) { out.push([' ', x[i]!]); i++; j++; }
    else if (j >= y.length || i < x.length && same[i + 1]![j]! >= same[i]![j + 1]!) out.push(['-', x[i++]!]);
    else out.push(['+', y[j++]!]);
  }
  return out;
}

// ------------------------------------------------------------------ help while writing policies

const system = ['granted', 'denied', 'relations', 'roles', 'aal', 'amr', 'auth_age', 'risk', 'approvals', 'emergency', 'delegated', 'client', 'now', 'hour', 'weekday'];
const obligations = ['require_aal 2', 'reauthenticate 300', 'require_approval 1', 'audit', 'mask_fields ', 'limit_fields ', 'no_export', 'rate 100/60', 'expires_in 3600', 'x_'];
const keywords = ['permit', 'forbid', 'principal', 'action', 'resource', 'context', 'when', 'unless', 'has', 'like', 'contains', 'containsAny', 'containsAll', 'true', 'false'];

/** What can stand where the text before the caret ends, and how much of it is there already. */
export function suggest(before: string, model: Model): { typed: string; options: string[] } {
  const line = before.slice(before.lastIndexOf('\n') + 1), none = { typed: '', options: [] };
  if (/^\s*\/\//.test(line)) return none;
  const types = Object.values(model.types ?? {}), pick = (re: RegExp, list: string[]) => {
    const m = re.exec(line);
    return m && { typed: m[1]!, options: [...new Set(list)].filter(x => x.startsWith(m[1]!) && x !== m[1]).sort() };
  };
  const names = (x?: Record<string, string>) => Object.keys(x ?? {});
  return pick(/Action::"([^"]*)$/, types.flatMap(t => Object.keys(t.actions ?? {})))
    ?? pick(/@obligation\("([^"]*)$/, obligations)
    ?? pick(/\bcontext\.sys\.(\w*)$/, system)
    ?? pick(/\bcontext(?:\.| has )(\w*)$/, [...names(model.context), 'sys'])
    ?? pick(/\bprincipal(?:\.| has )(\w*)$/, [...names(model.principal), 'kind', 'username', 'groups'])
    ?? pick(/\bresource(?:\.| has )(\w*)$/, types.flatMap(t => names(t.attributes)))
    ?? pick(/\bresource is (\w*)$/, Object.keys(model.types ?? {}))
    ?? (/"[^"]*$/.test(line.replaceAll(/"[^"]*"/g, '')) ? none : null)
    ?? pick(/^\s*@(\w*)$/, ['id', 'message', 'description', 'obligation'])
    ?? pick(/(?:^|[^\w.@:])([a-zA-Z]\w+)$/, keywords)
    ?? none;
}

// ------------------------------------------------------------------ what a decision asks for

const span = (s: number) => s % 86400 === 0 ? trn(s / 86400, '# day', '# days') : s % 3600 === 0 ? trn(s / 3600, '# hour', '# hours') : s % 60 === 0 ? trn(s / 60, '# minute', '# minutes') : trn(s, '# second', '# seconds');
/** A condition of an answer in words. Those of an application's own keep the name it gave them. */
export function obligation({ kind, args: [a = '', ...more] = [] }: Obligation): string {
  const all = [a, ...more].filter(Boolean).map(x => plain(x).toLowerCase()).join(comma), n = Number(a);
  switch (kind) {
    case 'require_aal': return n > 1 ? tr`a sign-in with a second factor` : tr`a sign-in`;
    case 'reauthenticate': return tr`a sign-in within the last ${span(n)}`;
    case 'require_approval': return trn(n, 'the approval of somebody else', 'the approval of # people');
    case 'audit': return tr`a record in the audit log`;
    case 'mask_fields': return tr`hiding the fields ${all}`;
    case 'limit_fields': return tr`showing only the fields ${all}`;
    case 'no_export': return tr`no export`;
    case 'rate': { const [count, per] = a.split('/'); return trn(Number(count), 'at most once in {0}', 'at most # times in {0}', span(Number(per))); }
    case 'expires_in': return tr`asking again after ${span(n)}`;
    default: return [plain(kind.replace(/^x_/, '')).toLowerCase(), all].filter(Boolean).join(' ');
  }
}

// ------------------------------------------------------------------ identity providers and webhooks

/** What stood in the braces of an offer's issuer: nothing if the address is another. */
export function partsOf(o: Pick<Offer, 'issuer' | 'fields'>, issuer: string): Record<string, string> | undefined {
  const names = [...o.issuer.matchAll(/\{(\w+)\}/g)].map(m => m[1]!), own = o.fields.some(f => f.key === 'issuer');
  if (own || !o.issuer) return {};
  const m = new RegExp('^' + o.issuer.split(/\{\w+\}/).map(s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('(.+?)') + '$').exec(issuer);
  return m && names.every((n, i) => new RegExp('^(' + (o.fields.find(f => f.key === n)?.pattern || '.*') + ')$').test(m[i + 1]!)) ? Object.fromEntries(names.map((n, i) => [n, m[i + 1]!])) : undefined;
}

/** The settings that a draft stands for. */
export function settingsOf(offer: Offer, d: Record<string, any>, old: FederationSettings = {}): FederationSettings {
  const out: Record<string, any> = { ...old, provider: old.provider ?? offer.key }, dir: Record<string, any> = { ...offer.ldap, ...old.ldap };
  if (offer.issuer) out.issuer = offer.issuer.replace(/\{(\w+)\}/g, (_, k) => String(d['f.' + k] ?? '').replace(/^https?:\/\//, '').replace(/\/+$/, ''));
  for (const f of offer.fields) {
    const v = d['f.' + f.key];
    if (f.goes === 'settings') { if (v) out[f.key] = v; } else if (f.goes === 'ldap') { if (v) dir[f.key] = v; else delete dir[f.key]; }
  }
  if (offer.kind === 'ldap') out.ldap = dir;
  if (offer.kind === 'oidc') out.scopes = d.scopes?.length ? d.scopes : offer.scopes;
  for (const k of ['domains', 'existing_only', 'trust_email', 'hidden', 'mfa', 'group_claim', 'groups', 'attributes', 'secret_expires_on', 'client_auth']) {
    const v = d[k], none = !v || typeof v === 'object' && !Object.keys(v).length;
    if (none) delete out[k]; else out[k] = v;
  }
  return out;
}

/** What a client has to be set to so that it proves itself without a secret. Each platform writes the subject of its tokens in its own way. */
export function proof(way: string, v: Record<string, string>, audience: string): Record<string, any> {
  const x = Object.fromEntries(Object.entries(v).map(([k, t]) => [k, t.trim()])) as Record<string, string>, [group, name] = [x.repo?.split('/')[0], x.repo?.split('/').slice(1).join('/')];
  const jwt = (w: Record<string, unknown>) => ({ token_endpoint_auth_method: 'private_key_jwt', workloads: [{ audience: x.audience || audience, ...w }] });
  switch (way) {
    case 'github': {
      const [owner, repo] = x.ids ? x.ids.split('/').map(s => '@' + s.trim()) : ['', ''];
      return jwt({ issuer: 'https://token.actions.githubusercontent.com', jwks_uri: 'https://token.actions.githubusercontent.com/.well-known/jwks', subject: `repo:${group}${owner}/${name}${repo}:` + (x.ref!.includes(':') ? x.ref : 'ref:refs/heads/' + x.ref) });
    }
    case 'gitlab': {
      const at = 'https://' + (x.server || 'gitlab.com').replace(/^https?:\/\//, '').replace(/\/+$/, '');
      return jwt({ issuer: at, jwks_uri: at + '/oauth/discovery/keys', subject: `project_path:${x.repo}:` + (x.ref!.includes(':') ? x.ref : 'ref_type:branch:ref:' + x.ref), ...(x.ids && { claims: { project_id: x.ids } }) });
    }
    case 'kubernetes': return jwt({ issuer: x.issuer, jwks_uri: x.keys, subject: `system:serviceaccount:${x.namespace}:${x.account}` });
    case 'key': {
      if (!x.key!.startsWith('{')) return { token_endpoint_auth_method: 'private_key_jwt', jwks_uri: x.key };
      const k = JSON.parse(x.key!);
      return { token_endpoint_auth_method: 'private_key_jwt', jwks: k.keys ? k : { keys: [k] } };
    }
    case 'certificate': return { token_endpoint_auth_method: 'tls_client_auth', [x.name!.includes('=') ? 'tls_client_auth_subject_dn' : 'tls_client_auth_san']: x.name };
  }
  return jwt({ ...(x.issuer && { issuer: x.issuer }), jwks_uri: x.keys, subject: x.subject });
}
/** The settings of a client with one more proof. Those of another method go, so that none of them counts again later. */
export function withProof(s: Record<string, any>, more: Record<string, any>) {
  const { jwks, jwks_uri, workloads = [], tls_client_auth_subject_dn: _, tls_client_auth_san: __, ...rest } = s;
  if ([s, more].some(x => x.token_endpoint_auth_method !== 'private_key_jwt')) return { ...rest, ...more };
  return { ...rest, ...(!more.jwks && !more.jwks_uri && { ...(jwks && { jwks }), ...(jwks_uri && { jwks_uri }) }), ...more, ...((workloads.length || more.workloads) && { workloads: [...workloads, ...more.workloads ?? []] }) };
}

/** Does something with each of a list, one after another. Run again after a failure, it goes on where it stopped. */
export const each = <T>(l: T[], run: (x: T) => unknown) => { const left = [...l]; return async () => { while (left.length) { await run(left[0]!); left.shift(); } }; };

/** Whether what was chosen brings events of a type. The server compares beginnings too. */
export const brings = (chosen: string, type: string) => chosen === '*' || type.startsWith(chosen);

/** A value that somebody else chose, for the one who decides by it: a text that could pass for another value, or turn the line around, stands in quotes. */
export const legible = (v: unknown): string => Array.isArray(v) ? `[${v.map(legible).join(', ')}]` : typeof v !== 'string' || /^[\p{L}\p{N}][\p{L}\p{M}\p{N} .:@/_-]*$/u.test(v) ? String(v)
  : JSON.stringify(v).replace(/[\p{C}\p{Zl}\p{Zp}]/gu, c => '\\u' + c.codePointAt(0)!.toString(16).padStart(4, '0'));
