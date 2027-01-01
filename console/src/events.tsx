// What happened: events of the audit log as people read them, newest first.
import { useState, type ReactNode } from 'react';
import { at, hosted, plain } from './lib';
import type { IconName } from './icons';
import { Icon } from './icons';
import { ID, Party, Thing, Values, refOf } from './names';
import type { AuditRow } from './types';
import { Ago, Button, Empty, Facts, Pages, State, Technical, When, inspect, tone } from './ui';
import { locale, tr, trn } from './i18n.ts';

/** Browser and system out of a user agent; the whole as a hint. */
export function device(ua: string): ReactNode {
  const browser = /(Edg|Firefox|Chrome|Safari)\//.exec(ua)?.[1], system = /(Windows|Android|iPhone|iPad|Mac OS|Linux)/.exec(ua)?.[1];
  return browser ? <span title={ua}>{(browser === 'Edg' ? tr`Edge` : browser) + (system ? ' ' + tr`on ${{ 'Mac OS': 'macOS' }[system] ?? system}` : '')}</span> : ua || tr`Unknown device`;
}

const icons: Record<string, IconName> = { login: 'authentication', session: 'sessions', user: 'users', group: 'groups', role: 'roles', access: 'governance', review: 'governance', delegation: 'governance', policy: 'edit', model: 'edit', application: 'apps', client: 'apps', relation: 'explorer', relations: 'explorer', relationship: 'explorer', relationships: 'explorer', password: 'keys', recovery: 'keys', decision: 'explorer', connection: 'connections', key: 'keys', token: 'keys', factor: 'keys', passkey: 'keys', tenant: 'organization', domain: 'organization', webhook: 'webhooks', scim: 'connections', audit: 'audit', backup: 'download' };
const On = ({ of }: { of: string }) => { const r = refOf(of); return r && r.type !== 'user' ? <Thing of={r} /> : <Party of={of} />; };
const title = (r: AuditRow) => r.title || plain(r.type);

function Details({ of: r }: { of: AuditRow }) {
  const { user_agent, request_id, ip, with: used, ...d }: Record<string, any> = { ...r.data, ...r.personal };
  return <><Facts list={[[tr`Result`, <State of={r.outcome} />], [tr`Time`, <When at={r.at} />], [tr`Performed by`, <Party of={r.actor} />], !!used && [tr`With`, <On of={used} />], !!r.target && [tr`Affected`, <On of={r.target} />], !!user_agent && [tr`Device`, device(user_agent)], !!ip && [tr`IP address`, ip]]} />
    {Object.keys(d).length > 0 && <><h3>{tr`Details`}</h3><Values of={d} /></>}
    {used && !hosted && <p className="also"><a href={at('audit', '', used)}>{tr`Show everything done with it`}</a></p>}
    {request_id && !hosted && <p className="also"><a href={at('audit', '', '', '', '', '', request_id)}>{tr`Show everything this request did`}</a></p>}
    <Technical of={{ Type: r.type, Actor: r.actor, Target: r.target, Request: request_id, Data: r.data }} /></>;
}

const days = new Intl.DateTimeFormat(locale, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' }), times = new Intl.DateTimeFormat(locale, { timeStyle: 'short' });
const said = (d: Date) => { const ago = Math.round((new Date().setHours(0, 0, 0, 0) - new Date(d).setHours(0, 0, 0, 0)) / 864e5); return ago === 0 ? tr`Today` : ago === 1 ? tr`Yesterday` : days.format(d); };

/** Several of one kind in a row, by one and the same, stand as one until somebody opens them. */
function pack(l: AuditRow[]): AuditRow[][] {
  const out: AuditRow[][] = [], key = (r: AuditRow) => [r.type, r.actor, r.target, r.outcome].join(' ');
  for (const r of l) { const last = out.at(-1); if (last && key(last[0]!) === key(r)) last.push(r); else out.push([r]); }
  return out.flatMap(p => p.length > 2 ? [p] : p.map(r => [r]));
}
function Several({ of, show }: { of: AuditRow[]; show: (r: AuditRow, more?: ReactNode) => ReactNode }) {
  const [open, set] = useState(false), n = of.length - 1;
  return <>{show(of[0]!, n > 0 && <button type="button" className="link" aria-expanded={open} onClick={() => set(!open)}>{open ? tr`Hide` : trn(n, 'and # more', 'and # more')}</button>)}{open && of.slice(1).map(r => show(r))}</>;
}

/** Events below the day they happened on; a few of them without, and with how long ago it was. */
export function Feed({ rows, few }: { rows: AuditRow[]; few?: boolean }) {
  const list = (l: AuditRow[]) => <ul className="events">{pack(l).map(p => <Several key={p[0]!.id} of={p} show={(r, more) => { const t = tone(r.outcome), bad = t === 'bad' || t === 'warn' ? t : '';
    return <li key={r.id}><span className={'sign ' + bad}><Icon name={bad === 'bad' ? 'alert' : icons[r.type.split('.')[0]!] ?? 'audit'} /></span>
      <div><p><span className="name">{title(r)}</span>{bad && <> <State of={r.outcome} /></>}{more && <> {more}</>}<ID of={r.type} /></p><p className="said"><Party of={r.actor} />{r.target && r.target !== r.actor && !/^(session|tenant):/.test(r.target) && <> → <On of={r.target} /></>}</p></div>
      {few ? <Ago at={r.at} /> : <time dateTime={r.at} title={new Date(r.at).toLocaleString(locale)}>{times.format(new Date(r.at))}</time>}
      <Button tone="quiet" onClick={() => { inspect(title(r), <Details of={r} />); }}>{tr`Details`}<span className="sr">{' '}{tr`of ${title(r)}`}</span></Button></li>; }} />)}</ul>;
  if (few) return list(rows);
  const groups: [string, AuditRow[]][] = [];
  for (const r of rows) { const d = said(new Date(r.at)); if (groups.at(-1)?.[0] === d) groups.at(-1)![1].push(r); else groups.push([d, [r]]); }
  return <>{groups.map(([d, l]) => <section key={d}><h2 className="day">{d}</h2>{list(l)}</section>)}</>;
}
export const Events = ({ path, query, none }: { path: string; query?: Record<string, any>; none?: ReactNode }) => <Pages<AuditRow> path={path} query={query} name={tr`Events`} none={none ?? <Empty icon="audit" title={tr`No activity yet`}>{tr`Events appear here as soon as something happens.`}</Empty>} list={rows => <Feed rows={rows} />} />;
