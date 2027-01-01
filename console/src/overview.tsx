// What an administrator sees first, and how the system is running.
import type { ReactNode } from 'react';
import { api, at, can, canAll, get, issuer, refresh, useData, words } from './lib';
import type { AuditPage, AuditRow, Overview as Data, Status as Running } from './types';
import { newApplication } from './apps';
import { newUser } from './people';
import { Feed } from './events';
import { ID, Named } from './names';
import { Days } from './charts';
import { Icon } from './icons';
import { Ago, Button, Copyable, Empty, Facts, Figure, Go, Head, Lead, Out, Panel, Segments, State, Table, Tag, Wait, When, bytes, docs, number, percent, sureThen, tenths } from './ui';
import { comma, tr, trn } from './i18n.ts';

/** What needs a person: how grave it is, in words, what to do about it, and where. */
const notices: Record<string, [level: 'bad' | 'warn', text: (n: number) => string, act: string, ...to: string[]]> = {
  single_owner: ['warn', () => tr`Only one person owns this organization. If they lose their devices, nobody can help them.`, tr`Add an owner`, 'assignments', 'role', 'owner'],
  clone_warning: ['bad', n => trn(n, '# passkey behaved as if it had been copied.', '# passkeys behaved as if they had been copied.'), tr`See sign-ins`, 'audit', 'login.'],
  tokens_expiring: ['warn', n => trn(n, '# API token expires within two weeks.', '# API tokens expire within two weeks.'), tr`Renew`, 'services'],
  secrets_expiring: ['warn', n => trn(n, 'The secret of # identity provider expires within a month, or has expired.', 'The secrets of # identity providers expire within a month, or have expired.'), tr`Renew`, 'connections'],
  audit_unsealed: ['bad', n => trn(n, '# audit event has waited over 15 minutes for a seal. The background work may have stopped.', '# audit events have waited over 15 minutes for a seal. The background work may have stopped.'), tr`Check status`, 'status'],
  requests_pending: ['warn', n => trn(n, '# access request waits for a decision.', '# access requests wait for a decision.'), tr`Review`, 'requests', 'pending'],
  emergencies_unchecked: ['bad', n => trn(n, '# emergency access not reviewed yet.', '# emergency accesses not reviewed yet.'), tr`Review`, 'requests', 'unchecked'],
  reviews_overdue: ['warn', n => trn(n, '# access review is overdue.', '# access reviews are overdue.'), tr`Continue`, 'reviews'],
  deliveries_failing: ['warn', n => trn(n, '# message could not be delivered.', '# messages could not be delivered.'), tr`See deliveries`, 'webhooks'],
  agents_silent: ['bad', n => trn(n, '# agent has stopped reporting.', '# agents have stopped reporting.'), tr`Check status`, 'status'],
  applications_without_policy: ['warn', n => trn(n, '# application has no active policies: every request is denied.', '# applications have no active policies: every request is denied.'), tr`Open applications`, 'apps'],
  restored: ['bad', () => tr`This installation was restored from a backup. Access that was removed since then may be back.`, tr`Go through it`, 'status'],
  policies_in_review: ['warn', n => trn(n, '# policy version waits for review.', '# policy versions wait for review.'), tr`Open applications`, 'apps'],
  domains_unverified: ['warn', n => trn(n, '# domain is not verified yet.', '# domains are not verified yet.'), tr`Verify`, 'organization', 'domains'],
};
const methods: Record<string, string> = { hwk: tr`Passkey`, pwd: tr`Password`, otp: tr`One-time code`, fed: tr`Identity provider`, mfa: tr`With two factors`, rc: tr`Recovery code`, email: tr`Code by email`, sms: tr`Code by text message` };
const ranges = ['7', '14', '30', '90'];

/** What is left to do before the first application works; nothing when all is done. */
/** Without the application for the command line, which nobody here made. */
const own = (a: Data['applications']) => ({ ...a, applications: a.applications - a.builtin, clients: a.clients - a.builtin });
function Start({ o }: { o: Data }) {
  const a = own(o.applications), app = canAll('tenant:applications.write');
  const steps: [boolean, string, string, ReactNode][] = [
    [a.applications > 0, tr`Create an application`, tr`An application is what you protect: a website, an app or an API.`, app && <Button onClick={newApplication}>{tr`Create`}</Button>],
    [a.clients > 0, tr`Connect it`, tr`A client gives your code its own ID to sign people in and to check access.`, <Go to={['developers', 'start']}>{tr`Quickstart`}</Go>],
    [a.with_policy > 0, tr`Publish policies`, tr`Until an application has policies, every access request is denied.`, <Go to={['apps']}>{tr`Open applications`}</Go>],
    [(o.people?.active ?? 2) > 1, tr`Invite your team`, tr`Add the people who will sign in or help you manage this.`, canAll('tenant:users.write') && <Button onClick={newUser}>{tr`Invite`}</Button>],
  ], done = steps.filter(s => s[0]).length;
  if (done === steps.length) return null;
  return <Panel title={tr`Get started`} note={tr`${done} of ${steps.length} done`}><ol className="todo">{steps.map(([ok, name, why, act], i) => <li key={name} className={ok ? 'done' : ''}><span className="n">{ok ? <Icon name="ok" /> : i + 1}</span><div><strong>{name}{ok && <span className="sr">{' '}{tr`(done)`}</span>}</strong>{!ok && <p>{why}</p>}</div>{!ok && act}</li>)}</ol></Panel>;
}

export function Overview({ days = '14' }: { days?: string }) {
  const range = ranges.includes(days) ? days : '14', q = useData(() => Promise.all([get<Data>('overview', { days: range }), can('tenant:audit.read') ? get<AuditPage>('audit', { limit: 8 }) : null]), range);
  const head = <Head title={tr`Overview`} lead={tr`Health and activity of this organization, and what needs you.`}><Segments label={tr`Time range`} now={range} list={ranges.map(d => [d, tr`${d} days`, at('overview', d)])} /><Button icon="refresh" label={tr`Refresh`} onClick={refresh} /></Head>;
  if (!q.data) return <>{head}<Wait on={q} /></>;
  const [o, events] = q.data, u = o.people, a = own(o.applications), began = o.methods?.filter(m => methods[m.name]).sort((x, y) => y.count - x.count) ?? [], most = Math.max(...began.map(m => m.count));
  const sum = <T,>(l: T[] | undefined, of: (r: T) => number) => (l ?? []).reduce((n, r) => n + of(r), 0), last = tr`in the last ${range} days`;
  const into = sum(o.sign_ins, r => r.succeeded), failed = sum(o.sign_ins, r => r.failed), denied = sum(o.decisions, r => r.deny), all = sum(o.decisions, r => r.allow + r.deny + r.indeterminate), broken = sum(o.decisions, r => r.indeterminate);
  return <>{head}
    {o.attention.length > 0 ? <section aria-label={tr`Needs attention`}><ul className="attention">{o.attention.map(n => {
      const [level, text, act, ...to] = notices[n.kind] ?? ['warn', () => words(n.kind) + ': ' + n.count, tr`Check status`, 'status'];
      return <li key={n.kind} className={level}><Icon name="alert" /><span>{text(n.count)}</span><Go to={to}>{act}</Go></li>;
    })}</ul></section> : <ul className="attention"><li className="good"><Icon name="ok" /><span>{tr`Everything is in order. Nothing needs your attention.`}</span></li></ul>}
    <Start o={o} />
    <div className="figures">
      {u && <Figure label={tr`Active users`} value={number.format(u.active)} note={[u.invited && trn(u.invited, '# invited', '# invited'), u.suspended && trn(u.suspended, '# suspended', '# suspended')].filter(Boolean).join(comma) || undefined} to={['users']} />}
      {o.sign_ins && <Figure label={tr`Sign-ins`} value={number.format(into)} note={failed ? trn(failed, '# failed', '# failed') : tr`None failed`} to={events ? ['audit', 'login.'] : undefined} />}
      {o.decisions && <Figure label={o.logs_permits ? tr`Access decisions` : tr`Denied requests`} value={number.format(o.logs_permits ? all : denied)} note={[o.logs_permits && trn(denied, '# denied', '# denied'), broken > 0 && trn(broken, '# without a decision', '# without a decision')].filter(Boolean).join(comma) || tr`Allowed ones are not logged`} />}
      {u && <Figure label={tr`Strong sign-in`} value={percent.format(u.active ? u.strong / u.active : 0)} note={tr`Passkey or authenticator`} to={['authentication']} />}
      {u && <Figure label={tr`Active sessions`} value={number.format(u.sessions)} note={tr`Now`} to={['sessions']} />}
      <Figure label={tr`Applications`} value={number.format(a.applications)} note={!a.applications ? tr`None yet` : a.with_policy === a.applications ? trn(a.clients, '# client', '# clients') : trn(a.with_policy, '# with policies', '# with policies')} to={['apps']} />
    </div>
    <div className="split">
      {o.sign_ins && <Panel title={tr`Sign-ins`}><Days name={tr`Sign-ins`} rows={o.sign_ins} none={tr`Nobody signed in ${last}.`} series={[{ name: tr`Succeeded`, color: 'a', of: r => r.succeeded }, { name: tr`Failed`, color: 'b', of: r => r.failed }]} /></Panel>}
      {o.decisions && <Panel title={tr`Access decisions`}><Days name={tr`Decisions`} rows={o.decisions} none={o.logs_permits ? tr`No application asked for a decision ${last}.` : tr`No request was denied ${last}.`} series={[...(o.logs_permits ? [{ name: tr`Allowed`, color: 'a' as const, of: (r: { allow: number }) => r.allow }] : []), { name: tr`Denied`, color: 'b', of: (r: { deny: number }) => r.deny }, { name: tr`No decision`, color: 'c', of: (r: { indeterminate: number }) => r.indeterminate }] as any} />
        {!o.logs_permits && <p className="small">{tr`Only denied requests are logged. Allowed ones can be logged too, in the settings.`}</p>}</Panel>}
    </div>
    <div className={began.length ? 'aside' : undefined}>
      {events && <Panel title={tr`Recent activity`} actions={<Go tone="quiet" to={['audit']}>{tr`Open audit log`}</Go>}>{events.items.length ? <Feed rows={events.items as AuditRow[]} few /> : <Empty>{tr`Nothing has happened yet.`}</Empty>}</Panel>}
      {began.length > 0 && <Panel title={tr`How people sign in`}><ul className="shares">{began.map(m => <li key={m.name}><span>{methods[m.name]}</span><meter min={0} max={most} value={m.count} aria-label={methods[m.name]} /><span className="n">{number.format(m.count)}</span></li>)}</ul><p className="small">{tr`Sessions begun ${last}. One can count under several methods. Days are in UTC.`}</p></Panel>}
    </div>
  </>;
}

// ------------------------------------------------------------------ operations

type Mark = 'good' | 'warn' | 'bad';
const old = (s: string | null | undefined, minutes: number) => !s || Date.now() - new Date(s).getTime() > minutes * 60000;

export function Status() {
  const q = useData(() => get<Running>('status')), head = (lead?: ReactNode) => <Head title={tr`System status`} lead={lead}><Button icon="refresh" onClick={refresh}>{tr`Check again`}</Button></Head>;
  if (!q.data) return <>{head()}<Wait on={q} /></>;
  const s = q.data, f = s.platform, silent = s.agents.filter(a => a.state === 'silent').length, r = s.restored;
  const checks: [string, Mark, ReactNode][] = [
    [tr`Server`, 'good', f ? <>{tr`Running, started ${<Ago at={f.started_at} />}`}</> : tr`Running`],
    [tr`Database`, f && f.database_ms > 100 ? 'warn' : 'good', f ? tr`Answers in ${tenths.format(f.database_ms)} ms` : tr`Answers`],
    [tr`Background work`, !s.jobs_at ? 'warn' : old(s.jobs_at, 10) ? 'bad' : 'good', s.jobs_at ? <>{tr`Last done ${<Ago at={s.jobs_at} />}`}</> : tr`Has not run yet`],
    [tr`Outgoing messages`, s.queue.given_up || s.queue.failing ? 'warn' : 'good', s.queue.waiting + s.queue.failing + s.queue.given_up ? tr`${s.queue.waiting} pending, ${s.queue.failing} failing, ${s.queue.given_up} given up` : tr`All delivered`],
    [tr`Audit log`, s.audit.late ? 'bad' : 'good', tr`${trn(s.audit.seals, '# seal', '# seals')}, ${trn(s.audit.unsealed, '# event', '# events')} not sealed yet` + (s.audit.late > 0 ? ' ' + tr`${s.audit.late} of them have waited for over 15 minutes.` : '')],
    [tr`Agents`, silent ? 'bad' : 'good', s.agents.length ? tr`${s.agents.length - silent} of ${s.agents.length} reporting` : tr`None in use`],
    [tr`Backup`, old(s.backup?.at, 48 * 60) ? 'warn' : 'good', s.backup ? <>{bytes(s.backup.bytes)}, <Ago at={s.backup.at} /></> : <>{tr`None made with ${<code>wardreeve backup</code>}. Backups made another way are not seen here.`}</>],
  ], bad = checks.filter(c => c[1] === 'bad').length, warn = checks.filter(c => c[1] === 'warn').length;
  return <>
    {head(<>{tr`Version ${s.version}, checked at ${<When at={s.now} />}`}</>)}
    <div className={'verdict ' + (bad ? 'deny' : warn ? '' : 'allow')}><Icon name={bad || warn ? 'alert' : 'ok'} /><div><strong>{bad ? tr`Something is not working` : warn ? tr`Working, with something to look at` : tr`All systems are working`}</strong><p>{bad || warn ? checks.filter(c => c[1] !== 'good').map(c => c[0]).join(', ') : tr`The server that answered checked everything below.`}</p></div></div>
    <Panel title={tr`Checks`}><ul className="checks">{checks.map(([name, state, text]) => <li key={name} className={state}><Icon name={state === 'good' ? 'ok' : 'alert'} /><strong>{name}<span className="sr">: {state === 'good' ? tr`In order` : state === 'warn' ? tr`Look at this` : tr`Not working`}</span></strong><span>{text}</span></li>)}</ul></Panel>
    {r && <Panel title={tr`Restored from a backup`} note={<>{tr`On ${<When at={r.at} />}. The data ends at ${<When at={r.until} />}; what was changed after that is as it was before. Go through these with your audit export, or with what webhooks told others.`}</>}>
      <Facts list={[[tr`People`, trn(r.suspended, '# is suspended. Those dismissed since can sign in: suspend them again.', '# are suspended. Those dismissed since can sign in: suspend them again.')], [tr`Role assignments`, trn(r.roles, '#, as it was then', '#, as they were then')], [tr`Clients with a secret`, tr`${number.format(r.secrets)}. Replace those secrets that were replaced since.`],
        [tr`API tokens`, r.voided ? trn(r.tokens, '# was ended: create a new one', '# were ended: create new ones') : trn(r.tokens, '# still works', '# still work')], [tr`Recovery codes`, r.voided ? trn(r.codes, 'Of # person was ended: they can create new ones', 'Of # people were ended: they can create new ones') : trn(r.codes, 'Of # person still work', 'Of # people still work')], [tr`Invited people`, trn(r.invited, '# needs a new link', '# need a new link')]]} />
      {canAll('tenant:settings.write') && <p className="below-it"><Button onClick={() => sureThen(tr`Is everything in order?`, tr`The notice disappears. The audit log keeps who confirmed it.`, tr`Mark as done`, () => api('DELETE', 'status/restored'))}>{tr`Mark as done`}</Button></p>}</Panel>}
    {f && <>
      <Panel title={tr`Requests`} note={tr`Since this server started, from its own measurements.`}>
        <Table name={tr`Requests by area`} rows={f.requests} none={tr`None yet.`} cols={[[tr`Area`, r => <span className="name">{r.area}</span>, r => r.area], [tr`Requests`, r => number.format(r.count), r => r.count], [tr`Failed`, r => r.failed ? <Tag tone="bad">{number.format(r.failed)}</Tag> : '0', r => r.failed], [tr`Average`, r => tr`${tenths.format(r.mean_ms)} ms`, r => r.mean_ms], [tr`95 % within`, r => tr`${number.format(r.p95_ms)} ms`, r => r.p95_ms]]} /></Panel>
      <div className="split">
        <Panel title={tr`Installation`}><Facts list={[['PostgreSQL', f.postgresql], [tr`Schema version`, String(f.schema)], [tr`Database size`, bytes(f.database_bytes)], [tr`Connections`, tr`${f.connections.busy} busy, ${f.connections.open} open, ${f.connections.max} at most`], [tr`Tenants`, String(f.tenants)], [tr`Built with`, f.go], [tr`Decisions not logged under load`, String(f.decisions_dropped)], [tr`Address`, issuer]]} /></Panel>
        <Panel title={tr`Configuration`} note={tr`Shows only whether something is configured.`}><Facts list={f.configured.map(c => [c.name, c.on ? <Tag tone="good">{tr`Configured`}</Tag> : <span className="none">{tr`Not configured`}</span>])} /></Panel>
      </div></>}
    <Panel title={tr`Agents`} note={<>{tr`An agent decides beside your application, from a signed copy of policies and relationships. ${<Out href={docs + 'deployment/agent.md'}>{tr`About agents`}</Out>}`}</>}>
      <Table name={tr`Agents`} rows={s.agents} none={<Empty>{tr`No agent reported during the last day.`}</Empty>} cols={[[tr`Agent`, a => <Lead note={a.application}>{a.instance || <Named of={{ type: 'client', id: a.client_id }} />}</Lead>], [tr`Status`, a => <><State of={a.state} /><ID of={a.revision} /></>], [tr`Version`, a => a.version], [tr`Last report`, a => <Ago at={a.seen_at} />], [tr`Running since`, a => <When at={a.started_at} />]]} /></Panel>
    {f && <Panel title={tr`Diagnosis`} note={tr`Run these on the server. They check the settings, the database and the keys, and print a report without secrets.`}><Copyable title={tr`Terminal`} text={'wardreeve doctor\nwardreeve diagnostics'} /></Panel>}
  </>;
}
