// What needs no browser, and is tested without one.
import type { Obligation, Path, Ref, Node as Subject, Tuple } from './schema';
import type { Model } from './types';

export class Problem extends Error {
  status: number;
  code?: string;
  required?: Obligation[];
  constructor(status: number, body: { detail?: string; title?: string; code?: string; required?: Obligation[] }) {
    super(body.detail || body.title || 'The server answered with status ' + status + '.');
    this.status = status;
    this.code = body.code;
    this.required = body.required;
  }
}
/** A mistake of the person or a refusal, in contrast to a fault in the program. */
export const wrong = (detail: string) => new Problem(0, { detail });

/** What turns old into now as a JSON merge patch: null removes. */
export function change(old: any, now: any): any {
  const plain = (x: any) => x && typeof x === 'object' && !Array.isArray(x), out: any = {};
  for (const k of Object.keys({ ...old, ...now })) {
    if (!(k in now)) out[k] = null;
    else if (plain(old?.[k]) && plain(now[k])) out[k] = change(old[k], now[k]);
    else out[k] = now[k];
  }
  return out;
}

export const node = (n: Subject | Ref) => n.type + ':' + n.id + ('relation' in n && n.relation ? '#' + n.relation : '');
export const tuple = (t: Tuple) => node(t.object) + '#' + t.relation + '@' + node(t.subject);
export function readNode(s: string): Subject {
  const m = /^([^:]+):([^#]+)(?:#(.+))?$/.exec(s.trim());
  if (!m) throw wrong('Write it as type:id or type:id#relation.');
  return { type: m[1]!, id: m[2]!, ...(m[3] && { relation: m[3] }) };
}
export function readTuple(s: string): Tuple {
  const m = /^([^:]+):([^#]+)#([^@]+)@(.+)$/.exec(s.trim());
  if (!m) throw wrong('Write a relationship as type:id#relation@type:id.');
  return { object: { type: m[1]!, id: m[2]! }, relation: m[3]!, subject: readNode(m[4]!) };
}
export const words = (s: string) => s.replaceAll('_', ' ');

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
  if (path.via.length > 1) out.push('through ' + (chain(path)[1]!.node.split(':')[0] === 'group' ? 'a group' : 'another object'));
  if (path.on !== object) out.push(path.on.startsWith('tenant:') ? 'from the whole organization' : 'inherited from above');
  if (!out.length) out.push('direct');
  if (path.until) out.push('temporary');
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
