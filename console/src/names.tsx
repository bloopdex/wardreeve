// How things are shown: by their name, and never by their ID. Whoever develops can have IDs shown beside them.
import type { ReactNode } from 'react';
import { word, capital, at, can, canAll, hosted, isID, kindWord, me, nameless, plain, readable, technical, unnamed, useName, words } from './lib';
import type { Node, Ref } from './schema';
import { locale, tr, trn } from './i18n.ts';

/** Pages about one thing. The others have none. */
const pages: Record<string, string> = { user: 'users', group: 'groups', application: 'apps', role: 'roles', connection: 'connections', webhook: 'webhooks', review: 'reviews' };
/** Who may see names of a kind: only then is a missing name a sign that the thing is gone. */
const sees: Record<string, string> = { user: 'tenant:users.read', group: 'tenant:groups.read', api_token: 'tenant:users.read', connection: 'tenant:connections.read', webhook: 'tenant:webhooks.write', review: 'tenant:access.read' };

/** Something by its name, as a link to its page if it has one. */
export function Named({ of: r, plain: bare }: { of: Ref | Node; /** Without a link. */ plain?: boolean }) {
  const name = useName(r.type === 'tenant' ? null : r), relation = 'relation' in r && r.relation, page = pages[r.type];
  const text = r.type === 'role' && (!name || name === r.id) && !isID(r.id) ? word(r.id) : name ?? nameless(r, unnamed(r) && can(sees[r.type] ?? 'tenant:read'));
  const to = bare || hosted || r.id === '*' || r.type === 'tenant' ? undefined : page ? name && at(page, r.id) : r.type.includes('.') && canAll('tenant:access.read') ? at('explorer', 'graph', r.type, r.id) : undefined;
  const shown = <>{to ? <a href={to}>{text}</a> : name || r.id === '*' || r.type === 'tenant' ? text : <span className="nameless">{text}</span>}<ID of={r.id} /></>;
  return relation ? <>{relation === 'member' ? tr`members of ${shown}` : relation === 'manager' ? tr`managers of ${shown}` : tr`${plain(relation).toLowerCase()} of ${shown}`}</> : shown;
}
/** The same with what kind of thing it is before its name: “Document Budget 2027”. */
export function Thing({ of: r, plain: bare }: { of: Ref; plain?: boolean }) {
  const name = useName(r.type === 'tenant' ? null : r); // without one, what stands instead says the kind already
  return <>{name && <span className="kind">{capital(kindWord(r.type))} </span>}<Named of={r} plain={bare} /></>;
}
/** What something applies to, standing alone in a list. */
export const Scope = ({ of }: { of: Ref }) => of.type === 'tenant' ? <>{tr`Whole organization`}</> : <Thing of={of} />;
/** An ID, for developers who asked for them. */
export function ID({ of }: { of?: string | null }) { return technical.use() && of && of !== '*' ? <> <code className="id">{of}</code></> : null; }

/** What the log and explanations name as type:id, or by a word such as “system”. */
export const refOf = (s: string): Ref | undefined => { const i = s.indexOf(':'); return i > 0 ? { type: s.slice(0, i), id: s.slice(i + 1) } : undefined; };
export function Party({ of }: { of: string }) {
  const r = refOf(of);
  if (!r) return <>{{ system: 'Wardreeve', operator: tr`Operator`, '': '–' }[of] ?? words(of)}</>;
  if (r.type === 'user' && r.id === me().user.id) return <>{tr`You`}<ID of={r.id} /></>;
  return <Named of={r} />;
}
/** Text of the server with names in place of the IDs in it. */
export const Readable = ({ text }: { text: string }) => <>{readable(text).map((x, i) => typeof x === 'string' ? x : <Named key={i} of={x} />)}</>;

/** A role as people see it: its title, or its name in words. */
export function RoleName({ of, link }: { of: string; link?: boolean }) {
  const name = useName({ type: 'role', id: of }), text = name && name !== of ? name : word(of);
  return link && !hosted ? <a href={at('roles', of)}>{text}</a> : <>{text}</>;
}

/** Values of any shape, readable: names for IDs, words for keys. */
export function Values({ of }: { of: Record<string, unknown> }) {
  const list = Object.entries(of).filter(([, v]) => v !== '' && v !== null && v !== undefined && !(Array.isArray(v) && !v.length));
  return <dl className="values">{list.map(([k, v]) => <div key={k}><dt>{labels[k] ?? plain(k)}</dt><dd><Value of={v} name={k} /></dd></div>)}</dl>;
}
/** What the log calls by the short words of the standards. */
const labels: Record<string, string> = { aal: tr`Assurance level`, amr: tr`Signed in with`, alg: tr`Algorithm`, slug: tr`Short name`, idp: tr`Identity provider`, acr: tr`Assurance level`,
  action: tr`Action`, actions: tr`Actions`, added: tr`Added`, removed: tr`Removed`, api_tokens: tr`API tokens`, asked_by: tr`Asked by`, audience: tr`Audience`, comment: tr`Comment`, created: tr`Created`, enabled: tr`Enabled`, error: tr`Error`, events: tr`Events`, failed: tr`Failed`, fields: tr`Fields`, host: tr`Host`, how: tr`How`, includes: tr`Includes`, issuer: tr`Issuer`, items: tr`Items`, kind: tr`Kind`, name: tr`Name`, object: tr`Object`, permissions: tr`Permissions`, reason: tr`Reason`, relationships: tr`Relationships`, risk: tr`Risk`, role: tr`Role`, roles: tr`Roles`, scope: tr`Scope`, scopes: tr`Scopes`, session: tr`Session`, sessions: tr`Sessions`, state: tr`State`, status: tr`Status`, step: tr`Step`, synced: tr`Synced`, temporary: tr`Temporary`, token: tr`Token`, type: tr`Type`, until: tr`Until`, user: tr`User`, users: tr`Users`, version: tr`Version`, why: tr`Why`, minutes: tr`Minutes`, signals: tr`Signals`, domains: tr`Domains`, connection: tr`Connection`, document: tr`Document`, before: tr`Before`, after: tr`After`, previous: tr`Previous`, previous_state: tr`Previous state`, secret_changed: tr`Secret changed`, rows: tr`Rows`, redirect_uris: tr`Redirect URIs`, grants: tr`Grants`, settings: tr`Settings`, last_seal: tr`Last seal`, undecided: tr`Undecided`,
  new_device: tr`New device`, new_network: tr`New network`, failed_attempts: tr`Failed attempts`, username: tr`Username`, email: tr`Email`, phone: tr`Phone`, language: tr`Language`, attributes: tr`Attributes`, valid_until: tr`Valid until` };
export const ways: Record<string, string> = { hwk: tr`Passkey`, swk: tr`Passkey`, pwd: tr`Password`, otp: tr`Code from an app`, fed: tr`Identity provider`, mfa: tr`Two factors`, rc: tr`Recovery code`, email: tr`Code by email`, sms: tr`Code by text message`, link: tr`Link by email` };
const kindsOfKeys: Record<string, string> = { to: 'user', user: 'user', client: 'client', role: 'role', group: 'group', session: 'session', connection: 'connection' };
function Value({ of: v, name }: { of: unknown; name: string }): ReactNode {
  if (typeof v === 'boolean') return v ? tr`yes` : tr`no`;
  if (Array.isArray(v)) return <ul>{v.slice(0, 50).map((x, i) => <li key={i}><Value of={x} name={name.replace(/s$/, '')} /></li>)}{v.length > 50 && <li>{trn(v.length - 50, 'and # more', 'and # more')}</li>}</ul>;
  if (v && typeof v === 'object') return <Values of={v as Record<string, unknown>} />;
  const s = String(v);
  if (/^\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-]\d\d:\d\d)$/.test(s)) return <time dateTime={s}>{new Date(s).toLocaleString(locale)}</time>;
  if (name === 'amr' && ways[s]) return <>{ways[s]}</>;
  if (name === 'signal' || name === 'field') return <>{labels[s] ?? plain(s)}</>;
  if (name === 'role') return <RoleName of={s} />;
  if (isID(s) || kindsOfKeys[name] === 'client') { const type = kindsOfKeys[name]; return type ? <Named of={{ type, id: s }} /> : <><span className="nameless">{tr`not shown`}</span><ID of={s} /></>; }
  return <Readable text={s} />;
}
