// What an administrator sees first, and how the system is running.
import type { ReactNode } from 'react';
import { api, can, canAll, get, issuer, me, refresh, useData, words } from './lib';
import type { AuditPage, AuditRow, Overview as Data, Status as Running } from './types';
import { eventCols } from './account';
import { Days } from './charts';
import { Icon } from './icons';
import { Ago, Button, sureThen, Copyable, Facts, Head, Link, Out, Panel, State, Table, Tag, Tile, Wait, When, bytes, docs, number } from './ui';

const many = (n: number, one: string, more: string) => n === 1 ? '1 ' + one : number.format(n) + ' ' + more;
/** What needs a person: how grave it is, in words, and where to do something about it. */
const notices: Record<string, [level: 'bad' | 'warn', text: (n: number) => string, ...to: string[]]> = {
  single_owner: ['warn', () => 'Only one person owns this organization. If they lose their devices, nobody can help them.', 'assignments', 'role', 'owner'],
  clone_warning: ['bad', n => many(n, 'passkey behaved', 'passkeys behaved') + ' as if it had been copied.', 'audit', 'login.'],
  tokens_expiring: ['warn', n => many(n, 'API token ends', 'API tokens end') + ' within two weeks.', 'services'],
  audit_unsealed: ['bad', n => many(n, 'event has', 'events have') + ' waited over 15 minutes for a seal. The background work may have stopped.', 'status'],
  requests_pending: ['warn', n => many(n, 'request waits', 'requests wait') + ' for a decision.', 'requests', 'pending'],
  emergencies_unchecked: ['bad', n => many(n, 'emergency access', 'emergency accesses') + ' nobody has looked at yet.', 'requests', 'unchecked'],
  reviews_overdue: ['warn', n => many(n, 'access review is', 'access reviews are') + ' overdue.', 'reviews'],
  deliveries_failing: ['warn', n => many(n, 'message', 'messages') + ' could not be delivered.', 'webhooks'],
  agents_silent: ['bad', n => many(n, 'agent has', 'agents have') + ' fallen silent.', 'status'],
  applications_without_policy: ['warn', n => many(n, 'application has', 'applications have') + ' no active policies: every question is refused.', 'apps'],
  restored: ['bad', () => 'This installation was restored from a backup. Access that was taken away since then may be back.', 'status'],
  policies_in_review: ['warn', n => many(n, 'policy version waits', 'policy versions wait') + ' for review.', 'apps'],
  domains_unverified: ['warn', n => many(n, 'host name is', 'host names are') + ' not verified yet.', 'organization'],
};
const methods: Record<string, string> = { hwk: 'Passkey', pwd: 'Password', otp: 'Code', fed: 'Identity provider', mfa: 'With two factors', rc: 'Recovery code', email: 'Code by email', sms: 'Code by text message' };

export function Overview() {
  const q = useData(() => Promise.all([get<Data>('overview'), can('tenant:audit.read') ? get<AuditPage>('audit', { limit: 8 }) : null]));
  if (!q.data) return <><Head title="Overview" /><Wait on={q} /></>;
  const [o, events] = q.data, u = o.people, a = o.applications, share = u && u.active ? Math.round(u.strong / u.active * 100) : 0, began = o.methods?.filter(m => methods[m.name]) ?? [], most = Math.max(...began.map(m => m.count));
  return <>
    <Head title="Overview" lead={<>{me().tenant.name} · <code>{issuer}</code></>}><Button onClick={refresh}>Refresh</Button></Head>
    {o.attention.length > 0 ? <Panel title="Needs attention"><ul className="attention">{o.attention.map(n => {
      const [level, text, ...to] = notices[n.kind] ?? ['warn', () => words(n.kind) + ': ' + n.count, 'status'];
      return <li key={n.kind} className={level}><Icon name="alert" /><span>{text(n.count)}</span><Link to={to}>Look</Link></li>;
    })}</ul></Panel> : <p className="notice calm"><Icon name="ok" />Nothing needs your attention.</p>}
    <div className="tiles">
      {u && <><Tile icon="users" label="Active people" value={number.format(u.active)} note={[u.invited && u.invited + ' invited', u.suspended && u.suspended + ' suspended'].filter(Boolean).join(', ') || 'none waiting'} to={['users']} />
        <Tile icon="roles" label="With a strong sign-in" value={share + ' %'} note="have a passkey or an authenticator app" to={['authentication']} />
        <Tile icon="sessions" label="Sessions now" value={number.format(u.sessions)} to={['sessions']} /></>}
      <Tile icon="apps" label="Applications" value={number.format(a.applications)} note={a.with_policy + ' with active policies, ' + many(a.clients, 'client', 'clients')} to={['apps']} />
    </div>
    <div className="split">
      {o.sign_ins && <Panel title="Sign-ins" note="The last 14 days, in UTC."><Days name="Sign-ins" rows={o.sign_ins} none="Nobody has signed in during the last 14 days." series={[{ name: 'Succeeded', color: 'a', of: r => r.succeeded }, { name: 'Failed', color: 'b', of: r => r.failed }]} />
        {began.length > 0 && <><h3>How sessions of the last 30 days began</h3><ul className="shares">{began.map(m => <li key={m.name}><span>{methods[m.name]}</span><meter min={0} max={most} value={m.count} aria-label={methods[m.name]} /><span className="n">{number.format(m.count)}</span></li>)}</ul></>}</Panel>}
      {o.decisions && <Panel title="Decisions" note={'The last 14 days, in UTC, from the log.' + (o.logs_permits ? '' : ' Only refusals are kept; permits can be logged too under Organization.')}><Days name="Decisions" rows={o.decisions} none={o.logs_permits ? 'No application has asked during the last 14 days.' : 'Nothing was refused during the last 14 days.'} series={[...(o.logs_permits ? [{ name: 'Allowed', color: 'a' as const, of: (r: { allow: number }) => r.allow }] : []), { name: 'Refused', color: 'b', of: (r: { deny: number }) => r.deny }, { name: 'Could not tell', color: 'c', of: (r: { indeterminate: number }) => r.indeterminate }] as any} /></Panel>}
    </div>
    {events && <Panel title="Latest events" actions={<Link to={['audit']}>The whole audit log</Link>}><Table name="Latest events" rows={events.items as AuditRow[]} none="Nothing has happened." cols={eventCols(events.names)} /></Panel>}
  </>;
}

// ------------------------------------------------------------------ operations

const Check = ({ name, state, children }: { name: string; state: 'good' | 'warn' | 'bad'; children: ReactNode }) => <li className={state}><Icon name={state === 'good' ? 'ok' : 'alert'} /><strong>{name}</strong><span>{children}</span></li>;
const old = (s: string | null | undefined, minutes: number) => !s || Date.now() - new Date(s).getTime() > minutes * 60000;

export function Status() {
  const q = useData(() => get<Running>('status'));
  if (!q.data) return <><Head title="Status" /><Wait on={q} /></>;
  const s = q.data, f = s.platform, silent = s.agents.filter(a => a.state === 'silent').length;
  const r = s.restored;
  return <>
    <Head title="Status" lead={<>Version {s.version}. Looked at <When at={s.now} />, by the server that answered.</>}><Button onClick={refresh}>Look again</Button></Head>
    <ul className="checks">
      <Check name="Server" state="good">answers{f && <>, started <Ago at={f.started_at} /></>}</Check>
      <Check name="Database" state={f && f.database_ms > 100 ? 'warn' : 'good'}>{f ? <>answers in {f.database_ms.toFixed(1)} ms</> : 'answers'}</Check>
      <Check name="Background work" state={!s.jobs_at ? 'warn' : old(s.jobs_at, 10) ? 'bad' : 'good'}>{s.jobs_at ? <>last done <Ago at={s.jobs_at} /></> : 'has not run yet'}</Check>
      <Check name="Messages" state={s.queue.given_up || s.queue.failing ? 'warn' : 'good'}>{s.queue.waiting} waiting, {s.queue.failing} failing, {s.queue.given_up} given up</Check>
      <Check name="Audit log" state={s.audit.late ? 'bad' : 'good'}>{many(s.audit.seals, 'seal', 'seals')}, {many(s.audit.unsealed, 'event', 'events')} not sealed yet{s.audit.late > 0 && ', ' + s.audit.late + ' of them for over 15 minutes'}</Check>
      <Check name="Agents" state={silent ? 'bad' : 'good'}>{s.agents.length ? s.agents.length - silent + ' of ' + s.agents.length + ' heard from' : 'none are used'}</Check>
      <Check name="Backup" state={old(s.backup?.at, 48 * 60) ? 'warn' : 'good'}>{s.backup ? <>{bytes(s.backup.bytes)}, <Ago at={s.backup.at} /></> : <>none was made with <code>wardreeve backup</code>. If you back up the database another way, that is not seen here.</>}</Check>
    </ul>
    {r && <Panel title="Restored from a backup" note={<>On <When at={r.at} />. The data ends at <When at={r.until} />; what was changed after that is as it was before. Go through these with your audit export, or with what webhooks told others.</>}>
      <Facts list={[['People', r.suspended + ' are suspended. Those dismissed since can sign in: suspend them again.'], ['Role assignments', number.format(r.roles) + ', as they were then'], ['Clients with a secret', number.format(r.secrets) + '. Replace those secrets that were replaced since.'],
        ['API tokens', r.tokens + (r.voided ? ' were ended: make new ones' : ' still work')], ['Recovery codes', r.voided ? 'of ' + many(r.codes, 'person was', 'people were') + ' ended: they can make new ones' : 'of ' + many(r.codes, 'person', 'people') + ' still work'], ['Invited people', r.invited + ' need a new link']]} />
      {canAll('tenant:settings.write') && <Button onClick={() => sureThen('Everything is in order?', 'The notice disappears. The audit log keeps who confirmed it.', 'Yes, it was gone through', () => api('DELETE', 'status/restored'))}>It was gone through</Button>}</Panel>}
    <Panel title="Agents" note={<>Each decides beside an application from a signed copy of the policies and relationships. The server is at revision <code>{s.revision}</code>. <Out href={docs + 'deployment/agent.md'}>What an agent can and cannot promise</Out></>}>
      <Table name="Agents" rows={s.agents} none="No agent has fetched a copy during the last day." cols={[['Application', a => a.application], ['Instance', a => <code>{a.instance || a.client_id}</code>], ['Version', a => a.version], ['Heard from', a => <Ago at={a.seen_at} />], ['Running since', a => <When at={a.started_at} />], ['Its copy', a => <><State of={a.state} /> <code>{a.revision}</code></>]]} /></Panel>
    {f && <>
      <div className="split">
        <Panel title="Database"><Facts list={[['PostgreSQL', f.postgresql], ['Schema version', String(f.schema)], ['Size', bytes(f.database_bytes)], ['Connections', f.connections.busy + ' busy, ' + f.connections.open + ' open, ' + f.connections.max + ' at most'], ['Tenants', String(f.tenants)], ['Built with', f.go], ['Decisions not logged under load', String(f.decisions_dropped)]]} /></Panel>
        <Panel title="Set up" note="Whether something is configured, never how."><Table name="Set up" rows={f.configured} cols={[['', c => c.name], ['', c => c.on ? <Tag tone="good">yes</Tag> : <Tag>no</Tag>]]} /></Panel>
      </div>
      <Panel title="Requests" note="Since this server started. Times are from its own measurements; the upper end is given for 95 of 100.">
        <Table name="Requests by area" rows={f.requests} none="None yet." cols={[['Area', r => r.area], ['Requests', r => number.format(r.count)], ['Failed', r => r.failed ? <Tag tone="bad">{number.format(r.failed)}</Tag> : '0'], ['On average', r => r.mean_ms.toFixed(1) + ' ms'], ['95 of 100 within', r => number.format(r.p95_ms) + ' ms']]} /></Panel>
      <Panel title="Diagnosis" note="On the server, this checks the settings, the database and the keys, and prints a report without secrets."><Copyable text={'wardreeve doctor\nwardreeve diagnostics'} /></Panel></>}
  </>;
}
