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
import { Ago, Button, Copyable, Empty, Facts, Figure, Go, Head, Lead, Out, Panel, Segments, State, Table, Tag, Wait, When, bytes, docs, many, number, sureThen } from './ui';

const are = (n: number, one: string, more: string) => n === 1 ? '1 ' + one : number.format(n) + ' ' + more;
/** What needs a person: how grave it is, in words, what to do about it, and where. */
const notices: Record<string, [level: 'bad' | 'warn', text: (n: number) => string, act: string, ...to: string[]]> = {
  single_owner: ['warn', () => 'Only one person owns this organization. If they lose their devices, nobody can help them.', 'Add an owner', 'assignments', 'role', 'owner'],
  clone_warning: ['bad', n => are(n, 'passkey behaved', 'passkeys behaved') + ' as if it had been copied.', 'See sign-ins', 'audit', 'login.'],
  tokens_expiring: ['warn', n => are(n, 'API token expires', 'API tokens expire') + ' within two weeks.', 'Renew', 'services'],
  audit_unsealed: ['bad', n => are(n, 'audit event has', 'audit events have') + ' waited over 15 minutes for a seal. The background work may have stopped.', 'Check status', 'status'],
  requests_pending: ['warn', n => are(n, 'access request waits', 'access requests wait') + ' for a decision.', 'Review', 'requests', 'pending'],
  emergencies_unchecked: ['bad', n => are(n, 'emergency access', 'emergency accesses') + ' not reviewed yet.', 'Review', 'requests', 'unchecked'],
  reviews_overdue: ['warn', n => are(n, 'access review is', 'access reviews are') + ' overdue.', 'Continue', 'reviews'],
  deliveries_failing: ['warn', n => are(n, 'message', 'messages') + ' could not be delivered.', 'See deliveries', 'webhooks'],
  agents_silent: ['bad', n => are(n, 'agent has', 'agents have') + ' stopped reporting.', 'Check status', 'status'],
  applications_without_policy: ['warn', n => are(n, 'application has', 'applications have') + ' no active policies: every request is denied.', 'Open applications', 'apps'],
  restored: ['bad', () => 'This installation was restored from a backup. Access that was removed since then may be back.', 'Go through it', 'status'],
  policies_in_review: ['warn', n => are(n, 'policy version waits', 'policy versions wait') + ' for review.', 'Open applications', 'apps'],
  domains_unverified: ['warn', n => are(n, 'domain is', 'domains are') + ' not verified yet.', 'Verify', 'organization', 'domains'],
};
const methods: Record<string, string> = { hwk: 'Passkey', pwd: 'Password', otp: 'One-time code', fed: 'Identity provider', mfa: 'With two factors', rc: 'Recovery code', email: 'Code by email', sms: 'Code by text message' };
const ranges = ['7', '14', '30', '90'];

/** What is left to do before the first application works; nothing when all is done. */
/** Without the application for the command line, which nobody here made. */
const own = (a: Data['applications']) => ({ ...a, applications: a.applications - a.builtin, clients: a.clients - a.builtin });
function Start({ o }: { o: Data }) {
  const a = own(o.applications), app = canAll('tenant:applications.write');
  const steps: [boolean, string, string, ReactNode][] = [
    [a.applications > 0, 'Create an application', 'An application is what you protect: a website, an app or an API.', app && <Button onClick={newApplication}>Create</Button>],
    [a.clients > 0, 'Connect it', 'A client gives your code its own ID to sign people in and to check access.', <Go to={['developers', 'start']}>Quickstart</Go>],
    [a.with_policy > 0, 'Publish policies', 'Until an application has policies, every access request is denied.', <Go to={['apps']}>Open applications</Go>],
    [(o.people?.active ?? 2) > 1, 'Invite your team', 'Add the people who will sign in or help you manage this.', canAll('tenant:users.write') && <Button onClick={newUser}>Invite</Button>],
  ], done = steps.filter(s => s[0]).length;
  if (done === steps.length) return null;
  return <Panel title="Get started" note={done + ' of ' + steps.length + ' done'}><ol className="todo">{steps.map(([ok, name, why, act], i) => <li key={name} className={ok ? 'done' : ''}><span className="n">{ok ? <Icon name="ok" /> : i + 1}</span><div><strong>{name}{ok && <span className="sr"> (done)</span>}</strong>{!ok && <p>{why}</p>}</div>{!ok && act}</li>)}</ol></Panel>;
}

export function Overview({ days = '14' }: { days?: string }) {
  const range = ranges.includes(days) ? days : '14', q = useData(() => Promise.all([get<Data>('overview', { days: range }), can('tenant:audit.read') ? get<AuditPage>('audit', { limit: 8 }) : null]), range);
  const head = <Head title="Overview" lead="Health and activity of this organization, and what needs you."><Segments label="Time range" now={range} list={ranges.map(d => [d, d + ' days', at('overview', d)])} /><Button icon="refresh" label="Refresh" onClick={refresh} /></Head>;
  if (!q.data) return <>{head}<Wait on={q} /></>;
  const [o, events] = q.data, u = o.people, a = own(o.applications), began = o.methods?.filter(m => methods[m.name]).sort((x, y) => y.count - x.count) ?? [], most = Math.max(...began.map(m => m.count));
  const sum = <T,>(l: T[] | undefined, of: (r: T) => number) => (l ?? []).reduce((n, r) => n + of(r), 0), last = 'in the last ' + range + ' days';
  const into = sum(o.sign_ins, r => r.succeeded), failed = sum(o.sign_ins, r => r.failed), denied = sum(o.decisions, r => r.deny), all = sum(o.decisions, r => r.allow + r.deny + r.indeterminate), broken = sum(o.decisions, r => r.indeterminate);
  return <>{head}
    {o.attention.length > 0 ? <section aria-label="Needs attention"><ul className="attention">{o.attention.map(n => {
      const [level, text, act, ...to] = notices[n.kind] ?? ['warn', () => words(n.kind) + ': ' + n.count, 'Check status', 'status'];
      return <li key={n.kind} className={level}><Icon name="alert" /><span>{text(n.count)}</span><Go to={to}>{act}</Go></li>;
    })}</ul></section> : <ul className="attention"><li className="good"><Icon name="ok" /><span>Everything is in order. Nothing needs your attention.</span></li></ul>}
    <Start o={o} />
    <div className="figures">
      {u && <Figure label="Active users" value={number.format(u.active)} note={[u.invited && number.format(u.invited) + ' invited', u.suspended && number.format(u.suspended) + ' suspended'].filter(Boolean).join(', ') || undefined} to={['users']} />}
      {o.sign_ins && <Figure label="Sign-ins" value={number.format(into)} note={failed ? number.format(failed) + ' failed' : 'None failed'} to={events ? ['audit', 'login.'] : undefined} />}
      {o.decisions && <Figure label={o.logs_permits ? 'Access decisions' : 'Denied requests'} value={number.format(o.logs_permits ? all : denied)} note={[o.logs_permits && number.format(denied) + ' denied', broken > 0 && number.format(broken) + ' without a decision'].filter(Boolean).join(', ') || 'Allowed ones are not logged'} />}
      {u && <Figure label="Strong sign-in" value={(u.active ? Math.round(u.strong / u.active * 100) : 0) + ' %'} note="Passkey or authenticator" to={['authentication']} />}
      {u && <Figure label="Active sessions" value={number.format(u.sessions)} note="Now" to={['sessions']} />}
      <Figure label="Applications" value={number.format(a.applications)} note={!a.applications ? 'None yet' : a.with_policy === a.applications ? many(a.clients, 'client') : number.format(a.with_policy) + ' with policies'} to={['apps']} />
    </div>
    <div className="split">
      {o.sign_ins && <Panel title="Sign-ins"><Days name="Sign-ins" rows={o.sign_ins} none={'Nobody signed in ' + last + '.'} series={[{ name: 'Succeeded', color: 'a', of: r => r.succeeded }, { name: 'Failed', color: 'b', of: r => r.failed }]} /></Panel>}
      {o.decisions && <Panel title="Access decisions"><Days name="Decisions" rows={o.decisions} none={o.logs_permits ? 'No application asked for a decision ' + last + '.' : 'No request was denied ' + last + '.'} series={[...(o.logs_permits ? [{ name: 'Allowed', color: 'a' as const, of: (r: { allow: number }) => r.allow }] : []), { name: 'Denied', color: 'b', of: (r: { deny: number }) => r.deny }, { name: 'No decision', color: 'c', of: (r: { indeterminate: number }) => r.indeterminate }] as any} />
        {!o.logs_permits && <p className="small">Only denied requests are logged. Allowed ones can be logged too, in the settings.</p>}</Panel>}
    </div>
    <div className={began.length ? 'aside' : undefined}>
      {events && <Panel title="Recent activity" actions={<Go tone="quiet" to={['audit']}>Open audit log</Go>}>{events.items.length ? <Feed rows={events.items as AuditRow[]} few /> : <Empty>Nothing has happened yet.</Empty>}</Panel>}
      {began.length > 0 && <Panel title="How people sign in"><ul className="shares">{began.map(m => <li key={m.name}><span>{methods[m.name]}</span><meter min={0} max={most} value={m.count} aria-label={methods[m.name]} /><span className="n">{number.format(m.count)}</span></li>)}</ul><p className="small">Sessions begun {last}. One can count under several methods. Days are in UTC.</p></Panel>}
    </div>
  </>;
}

// ------------------------------------------------------------------ operations

type Mark = 'good' | 'warn' | 'bad';
const old = (s: string | null | undefined, minutes: number) => !s || Date.now() - new Date(s).getTime() > minutes * 60000;

export function Status() {
  const q = useData(() => get<Running>('status')), head = (lead?: ReactNode) => <Head title="System status" lead={lead}><Button icon="refresh" onClick={refresh}>Check again</Button></Head>;
  if (!q.data) return <>{head()}<Wait on={q} /></>;
  const s = q.data, f = s.platform, silent = s.agents.filter(a => a.state === 'silent').length, r = s.restored;
  const checks: [string, Mark, ReactNode][] = [
    ['Server', 'good', <>Running{f && <>, started <Ago at={f.started_at} /></>}</>],
    ['Database', f && f.database_ms > 100 ? 'warn' : 'good', f ? 'Answers in ' + f.database_ms.toFixed(1) + ' ms' : 'Answers'],
    ['Background work', !s.jobs_at ? 'warn' : old(s.jobs_at, 10) ? 'bad' : 'good', s.jobs_at ? <>Last done <Ago at={s.jobs_at} /></> : 'Has not run yet'],
    ['Outgoing messages', s.queue.given_up || s.queue.failing ? 'warn' : 'good', s.queue.waiting + s.queue.failing + s.queue.given_up ? s.queue.waiting + ' pending, ' + s.queue.failing + ' failing, ' + s.queue.given_up + ' given up' : 'All delivered'],
    ['Audit log', s.audit.late ? 'bad' : 'good', many(s.audit.seals, 'seal') + ', ' + many(s.audit.unsealed, 'event') + ' not sealed yet' + (s.audit.late > 0 ? ', ' + s.audit.late + ' of them for over 15 minutes' : '')],
    ['Agents', silent ? 'bad' : 'good', s.agents.length ? s.agents.length - silent + ' of ' + s.agents.length + ' reporting' : 'None in use'],
    ['Backup', old(s.backup?.at, 48 * 60) ? 'warn' : 'good', s.backup ? <>{bytes(s.backup.bytes)}, <Ago at={s.backup.at} /></> : <>None made with <code>wardreeve backup</code>. Backups made another way are not seen here.</>],
  ], bad = checks.filter(c => c[1] === 'bad').length, warn = checks.filter(c => c[1] === 'warn').length;
  return <>
    {head(<>Version {s.version}, checked at <When at={s.now} /></>)}
    <div className={'verdict ' + (bad ? 'deny' : warn ? '' : 'allow')}><Icon name={bad || warn ? 'alert' : 'ok'} /><div><strong>{bad ? 'Something is not working' : warn ? 'Working, with something to look at' : 'All systems are working'}</strong><p>{bad || warn ? checks.filter(c => c[1] !== 'good').map(c => c[0]).join(', ') : 'The server that answered checked everything below.'}</p></div></div>
    <Panel title="Checks"><ul className="checks">{checks.map(([name, state, text]) => <li key={name} className={state}><Icon name={state === 'good' ? 'ok' : 'alert'} /><strong>{name}<span className="sr">{state === 'good' ? ': in order' : state === 'warn' ? ': look at this' : ': not working'}</span></strong><span>{text}</span></li>)}</ul></Panel>
    {r && <Panel title="Restored from a backup" note={<>On <When at={r.at} />. The data ends at <When at={r.until} />; what was changed after that is as it was before. Go through these with your audit export, or with what webhooks told others.</>}>
      <Facts list={[['People', r.suspended + ' are suspended. Those dismissed since can sign in: suspend them again.'], ['Role assignments', number.format(r.roles) + ', as they were then'], ['Clients with a secret', number.format(r.secrets) + '. Replace those secrets that were replaced since.'],
        ['API tokens', r.tokens + (r.voided ? ' were ended: create new ones' : ' still work')], ['Recovery codes', r.voided ? 'Of ' + are(r.codes, 'person was', 'people were') + ' ended: they can create new ones' : 'Of ' + are(r.codes, 'person', 'people') + ' still work'], ['Invited people', r.invited + ' need a new link']]} />
      {canAll('tenant:settings.write') && <p className="below-it"><Button onClick={() => sureThen('Is everything in order?', 'The notice disappears. The audit log keeps who confirmed it.', 'Mark as done', () => api('DELETE', 'status/restored'))}>Mark as done</Button></p>}</Panel>}
    {f && <>
      <Panel title="Requests" note="Since this server started, from its own measurements.">
        <Table name="Requests by area" rows={f.requests} none="None yet." cols={[['Area', r => <span className="name">{r.area}</span>, r => r.area], ['Requests', r => number.format(r.count), r => r.count], ['Failed', r => r.failed ? <Tag tone="bad">{number.format(r.failed)}</Tag> : '0', r => r.failed], ['Average', r => r.mean_ms.toFixed(1) + ' ms', r => r.mean_ms], ['95 % within', r => number.format(r.p95_ms) + ' ms', r => r.p95_ms]]} /></Panel>
      <div className="split">
        <Panel title="Installation"><Facts list={[['PostgreSQL', f.postgresql], ['Schema version', String(f.schema)], ['Database size', bytes(f.database_bytes)], ['Connections', f.connections.busy + ' busy, ' + f.connections.open + ' open, ' + f.connections.max + ' at most'], ['Tenants', String(f.tenants)], ['Built with', f.go], ['Decisions not logged under load', String(f.decisions_dropped)], ['Address', issuer]]} /></Panel>
        <Panel title="Configuration" note="Shows only whether something is configured."><Facts list={f.configured.map(c => [c.name, c.on ? <Tag tone="good">Configured</Tag> : <span className="none">Not configured</span>])} /></Panel>
      </div></>}
    <Panel title="Agents" note={<>An agent decides beside your application, from a signed copy of policies and relationships. <Out href={docs + 'deployment/agent.md'}>About agents</Out></>}>
      <Table name="Agents" rows={s.agents} none={<Empty>No agent reported during the last day.</Empty>} cols={[['Agent', a => <Lead note={a.application}>{a.instance || <Named of={{ type: 'client', id: a.client_id }} />}</Lead>], ['Status', a => <><State of={a.state} /><ID of={a.revision} /></>], ['Version', a => a.version], ['Last report', a => <Ago at={a.seen_at} />], ['Running since', a => <When at={a.started_at} />]]} /></Panel>
    {f && <Panel title="Diagnosis" note="Run these on the server. They check the settings, the database and the keys, and print a report without secrets."><Copyable title="Terminal" text={'wardreeve doctor\nwardreeve diagnostics'} /></Panel>}
  </>;
}
