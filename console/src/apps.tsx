// Applications: registering them, their clients, relationships, and what was decided about them.
import { useState, type ReactNode } from 'react';
import { capital, api, at, can, canAll, change, get, go, issuer, kindWord, p, plain, refresh, slug as short, technical, useData, wrong, type Paged } from './lib';
import type { App, Client, LoggedDecision, NewClient, Settings, Tuple } from './types';
import { Scopes, Source, lasting } from './account';
import { Connect } from './developers';
import { reasonOf } from './explorer';
import { Icon } from './icons';
import { ID, Named, Thing, refOf } from './names';
import { Relationship, Said } from './relations';
import { Select, Value, objects, useModels, type Common } from './select';
import { proof, withProof } from './pure';
import { Studio, Versions } from './studio';
import { Ago, Avatar, Button, Copyable, Empty, Facts, Figure, Go, Head, Json, Lead, Link, Menu, Pages, Panel, Radios, Segments, Setting, Sheet, Tag, Technical, Table, Wait, When, act, ask, askThen, inspect, reveal, State, sure, sureThen, type TabList } from './ui';
import { comma, tr, trn } from './i18n.ts';

export type May = (x: string) => boolean;

export function Applications([slug, part = '', id, more]: string[]) {
  return slug ? <OneApplication slug={slug} part={part} id={id} more={more} /> : <List />;
}

const mark = (a: App) => <Avatar name={a.name} kind="app" />;
export async function newApplication() {
  const a = await ask<App>({
    title: tr`Create an application`, submit: tr`Create application`, done: tr`The application was created.`, run: v => {
      const slug = v.slug || short(v.name);
      if (!slug) throw wrong(tr`Enter a short name of lower-case letters.`);
      return api('POST', 'applications', { name: v.name, slug, settings: { require_assignment: v.require_assignment } });
    },
    form: [{ name: 'name', label: tr`Name`, required: true, max: 100, placeholder: tr`Customer portal` }, { name: 'slug', label: tr`Short name (optional)`, placeholder: 'customer-portal', help: tr`Lower-case letters, digits and -. Policies and your code use it, such as docs.document. Made from the name if you leave it empty, and it cannot be changed later.` },
      { name: 'require_assignment', label: tr`Only people with a role in it may sign in`, type: 'check' }],
  });
  if (a) go('apps', a.slug);
}

function List() {
  const button = canAll('tenant:applications.write') && <Button tone="primary" icon="plus" onClick={newApplication}>{tr`New application`}</Button>, q = useData(() => get<Paged<App>>('applications'));
  return <>
    <Head title={tr`Applications`} lead={tr`Everything people sign in to and everything that asks for access decisions.`}>{button}</Head>
    {!q.data ? <Wait on={q} /> : <Table name={tr`Applications`} rows={q.data.items} text={a => a.name + ' ' + a.slug} none={<Empty icon="apps" title={tr`No applications yet`} action={button}>{button ? tr`Create one, add a client, and copy the settings into your code. That takes a few minutes.` : tr`There are no applications that you may see.`}</Empty>}
      menu={a => [{ name: tr`Open`, icon: 'arrow', to: at('apps', a.slug) }, { name: tr`Clients`, icon: 'keys', to: at('apps', a.slug, 'clients') }, { name: tr`Policies`, icon: 'edit', to: at('apps', a.slug, 'policies') }, { name: tr`Settings`, icon: 'settings', to: at('apps', a.slug, 'settings') }]} cols={[
        [tr`Application`, a => <Lead mark={mark(a)} note={a.slug}><Link to={['apps', a.slug]}>{a.name}</Link></Lead>, a => a.name], [tr`Policies`, a => a.active_version ? <Tag tone="good">{tr`Version ${a.active_version}`}</Tag> : <Tag tone="warn">{tr`Not published`}</Tag>, a => a.active_version ?? 0], [tr`Open to`, a => a.settings.require_assignment ? tr`People with a role in it` : tr`Everyone here`], [tr`Created`, a => <When at={a.created_at} />, a => a.created_at]]} />}
  </>;
}

function OneApplication({ slug, part, id, more }: { slug: string; part: string; id?: string; more?: string }) {
  const q = useData(() => get<App>(p`applications/${slug}`), slug);
  if (!q.data) return <><Head title={tr`Application`} up={[tr`Applications`, 'apps']} /><Wait on={q} /></>;
  const app = q.data, may: May = x => can('application:' + x, 'application:' + app.id), up: [string, ...string[]][] = [[tr`Applications`, 'apps'], [app.name, 'apps', slug]];
  if (part === 'clients' && id) return <OneClient key={id} app={app} may={may} id={id} part={more} up={[...up, [tr`Clients`, 'apps', slug, 'clients']]} />;
  if (part === 'policies' && id) return <Studio key={id} app={app} may={may} id={id} up={[...up, [tr`Policies`, 'apps', slug, 'policies']]} />;
  const views: Record<string, () => ReactNode> = { '': () => <Summary app={app} may={may} />, clients: () => <Clients app={app} may={may} />, policies: () => <Versions app={app} may={may} />, relations: () => <Relations app={app} may={may} search={id} />, decisions: () => <Decisions app={app} result={id} />, settings: () => <AppSettings app={app} may={may} /> }, now = views[part] ? part : '';
  const tabs: TabList = { now: now || slug, list: [[tr`Overview`, 'apps', slug], [tr`Clients`, 'apps', slug, 'clients'], [tr`Policies`, 'apps', slug, 'policies'], may('relations.read') && [tr`Relationships`, 'apps', slug, 'relations'], may('decisions.explain') && [tr`Decisions`, 'apps', slug, 'decisions'], [tr`Settings`, 'apps', slug, 'settings']] };
  return <><Head title={app.name} mark={<Avatar name={app.name} kind="app" big />} up={[tr`Applications`, 'apps']} lead={app.slug} state={app.active_version ? undefined : <Tag tone="warn">{tr`Setup not finished`}</Tag>} tabs={tabs} />{views[now]!()}</>;
}

/** What one wants to know first: is it connected, what answers its questions, and what was asked last. */
function Summary({ app, may }: { app: App; may: May }) {
  const see = may('decisions.explain'), q = useData(() => Promise.all([get<Paged<Client>>(p`applications/${app.id}/clients`), see ? get<Paged<LoggedDecision>>(p`applications/${app.id}/decisions`, { limit: 6 }) : null]), app.id), to = (...x: string[]) => ['apps', app.slug, ...x];
  if (!q.data) return <Wait on={q} />;
  const [{ items: clients }, decisions] = q.data, last = decisions?.items ?? [], done = [true, clients.length > 0, !!app.active_version], step = (i: number, title: string, note: ReactNode, action: ReactNode) => <li className={done[i] ? 'done' : undefined}><span className="n" aria-hidden="true">{done[i] ? <Icon name="ok" /> : i + 1}</span><div><strong>{title}</strong>{done[i] && <span className="sr">{' '}{tr`(done)`}</span>}{!done[i] && <p>{note}</p>}</div>{!done[i] && action}</li>;
  return <>
    {done.includes(false) && <Panel title={tr`Finish setting up`} note={tr`Until policies are published, every request about ${app.name} is denied.`}><ol className="todo">
      {step(0, tr`Create the application`, '', null)}
      {step(1, tr`Add a client`, tr`It gives your website, app or service the credentials to connect.`, may('clients.write') && <Button tone="primary" onClick={() => newClient(app)}>{tr`Add client`}</Button>)}
      {step(2, tr`Publish policies`, tr`Say who may do what. You start from a small example that works.`, may('policies.write') && <Go to={to('policies', 'new')} tone={clients.length ? 'primary' : undefined}>{tr`Write policies`}</Go>)}</ol></Panel>}
    <div className="figures"><Figure label={tr`Clients`} value={clients.length} note={clients.length ? trn(clients.filter(c => c.enabled).length, '# enabled', '# enabled') : tr`None yet`} to={to('clients')} />
      <Figure label={tr`Active policies`} value={app.active_version ? tr`Version ${app.active_version}` : tr`None`} note={app.active_version ? tr`Answers every request` : tr`Everything is denied`} to={to('policies')} />
      <Figure label={tr`Who can sign in`} value={app.settings.require_assignment ? tr`Assigned` : tr`Everyone`} note={app.settings.require_assignment ? tr`Only people with a role in it` : tr`Anyone in the organization`} to={to('settings')} />
      <Figure label={tr`Two-factor sign-in`} value={(app.settings.min_aal ?? 0) > 1 ? tr`Required` : tr`Default`} note={(app.settings.min_aal ?? 0) > 1 ? tr`For everyone, every time` : tr`As the organization demands`} to={to('settings')} /></div>
    <div className="split">
      <Panel title={tr`Clients`} actions={clients.length > 0 && <Go tone="quiet" to={to('clients')}>{tr`View all`}</Go>}>{clients.length ? <ul className="rows">{clients.slice(0, 5).map(c => <li key={c.client_id}><Icon name="keys" /><Lead note={kindOf(c.settings)}><Link to={to('clients', c.client_id)}>{c.settings.client_name}</Link></Lead><Enabled c={c} /></li>)}</ul> : <Empty>{tr`Clients appear here once you add one.`}</Empty>}</Panel>
      {decisions && <Panel title={tr`Recent decisions`} actions={last.length > 0 && <Go tone="quiet" to={to('decisions')}>{tr`View all`}</Go>}>{last.length ? <ul className="rows">{last.map((d, i) => <li key={i}><Lead note={<><Named of={{ type: 'user', id: d.principal }} /> · <Ago at={d.at} /></>}>{plain(d.action)} <Thing of={on(d)} /></Lead><State of={d.result} /></li>)}</ul> : <Empty>{tr`Denied requests appear here. Allowed ones too, if the organization’s settings record them.`}</Empty>}</Panel>}
    </div><Technical of={{ ID: app.id, Settings: app.settings }} /></>;
}

function AppSettings({ app: a, may }: { app: App; may: May }) {
  const remove = async () => { if (await sure(tr`Delete ${a.name}?`, tr`Its clients, policies and relationships are erased. Applications that sign in through it stop working.`, tr`Delete application`, () => api('DELETE', p`applications/${a.id}`), tr`${a.name} was deleted.`)) go('apps'); };
  return <><Sheet key={JSON.stringify(a)} disabled={!may('write')} text={tr`Your changes to the application are not saved.`} run={({ name, audience, hosts, open, ...s }) => api('PATCH', p`applications/${a.id}`, { name, ...(audience && { audience }), settings: { ...s, min_aal: Number(s.min_aal), published_clients: hosts.length || open.length ? { hosts, scopes: open } : null } }, undefined, a)} of={[
    { title: tr`General`, fields: [{ name: 'name', label: tr`Name`, value: a.name, required: true, max: 100 }, { name: 'audience', label: tr`Audience`, value: a.audience, help: tr`Access tokens name it as their recipient, usually the address of the application’s API.` }] },
    { title: tr`Sign-in`, note: tr`On top of the sign-in rules of the organization.`, fields: [{ name: 'require_assignment', label: tr`Only people with a role in it may sign in`, type: 'check', value: a.settings.require_assignment },
      { name: 'min_aal', label: tr`Two-factor authentication`, type: 'select', value: a.settings.min_aal ?? 0, options: [{ value: 0, label: tr`As the organization demands` }, { value: 2, label: tr`Always required` }] }] },
    { title: tr`Clients that nobody registers`, note: tr`For assistants and other programs that use this application’s API or MCP server and describe themselves at an address on the web. People are asked every time. Empty: only registered clients get in.`, fields: [
      { name: 'hosts', label: tr`Take clients from`, type: 'lines', value: a.settings.published_clients?.hosts, rows: 2, placeholder: 'assistant.example.com', help: tr`Host names, one per line. *.example.com means every host below it, and * any program of anybody.` },
      { name: 'open', label: tr`Scopes they may ask for`, type: 'lines', value: a.settings.published_clients?.scopes, rows: 3, placeholder: 'tools.use', help: tr`One per line. The audience above has to be the address of the API, as people enter it.` }] },
    { title: tr`Policy changes`, fields: [{ name: 'four_eyes', label: tr`Require approval by a second person`, type: 'check', value: a.settings.four_eyes, help: tr`Someone else has to approve a version before it can be published.` }] }]} />
    {canAll('tenant:applications.write') && <div className="after-sheet"><Setting title={tr`Delete application`} note={tr`Erases its clients, policies and relationships.`}><Button tone="danger" onClick={remove}>{tr`Delete application`}</Button></Setting></div>}</>;
}

// ------------------------------------------------------------------ clients

const device = 'urn:ietf:params:oauth:grant-type:device_code', exchange = 'urn:ietf:params:oauth:grant-type:token-exchange';
const presets: Record<string, { label: string; note: string; auth: string; grants: string[]; scopes: string[]; own?: boolean }> = {
  web: { label: tr`Website with a server`, note: tr`Signs people in and asks for decisions. The usual choice.`, auth: 'client_secret_basic', grants: ['authorization_code', 'refresh_token', 'client_credentials'], scopes: ['openid', 'profile', 'email', 'offline_access', 'authz.check', 'authz.write'] },
  spa: { label: tr`Browser or mobile app`, note: tr`Runs on the user’s device, without a server that could keep a secret.`, auth: 'none', grants: ['authorization_code', 'refresh_token'], scopes: ['openid', 'profile', 'email', 'offline_access'] },
  service: { label: tr`Service or job`, note: tr`Acts for itself, without anybody signing in.`, auth: 'client_secret_basic', grants: ['client_credentials'], scopes: ['authz.check', 'authz.write'] },
  own: { label: tr`Website with its own sign-in pages`, note: tr`People never see a page of Wardreeve. Its server then handles their passwords, so only an owner can create it, for applications of this organization.`, auth: 'client_secret_basic', grants: ['authorization_code', 'refresh_token', 'client_credentials'], scopes: ['openid', 'profile', 'email', 'offline_access', 'account', 'account.manage', 'login', 'authz.check', 'authz.write'], own: true },
  device: { label: tr`Television or command line`, note: tr`People confirm the sign-in on another device.`, auth: 'none', grants: [device, 'refresh_token'], scopes: ['openid', 'profile', 'offline_access'] },
  agent: { label: tr`Decision agent`, note: tr`Decides beside the application from a copy of the policies.`, auth: 'client_secret_basic', grants: ['client_credentials'], scopes: ['authz.check', 'authz.sync'] },
};
/** Which of these a client is, or nearly. */
const kindOf = (s: Settings) => s.document_until ? tr`Describes itself, not registered` : presets[s.login_origins?.length ? 'own' : s.scopes.includes('authz.sync') ? 'agent' : s.grant_types.includes(device) ? 'device' : s.grant_types.includes('authorization_code') ? s.token_endpoint_auth_method === 'none' ? 'spa' : 'web' : 'service']!.label;
const grantNames: Record<string, string> = { authorization_code: tr`Sign people in`, refresh_token: tr`Keep people signed in`, client_credentials: tr`Act for itself`, [device]: tr`Sign in on another device`, [exchange]: tr`Act on somebody’s behalf` };
const auths: Record<string, string> = { none: tr`None: public client`, client_secret_basic: tr`Client secret`, client_secret_post: tr`Client secret, sent in the form`, private_key_jwt: tr`Private key`, tls_client_auth: tr`Certificate of an authority`, self_signed_tls_client_auth: tr`Self-signed certificate` };
/** The name that the standard has, for those who configure a library. */
const standard = (name: string) => name.replace('urn:ietf:params:oauth:grant-type:', '');
const choices = (of: Record<string, string>) => Object.entries(of).map(([value, label]) => ({ value, label: plain(label) + ' (' + standard(value) + ')' }));
const Enabled = ({ c }: { c: Client }) => c.enabled ? <Tag tone="good">{tr`Enabled`}</Tag> : <Tag tone="bad">{tr`Disabled`}</Tag>;

/** What kind of client it is, and what has to be known for that kind. */
function How({ name }: Common) {
  const [kind, set] = useState('web'), [uris, type] = useState(''), x = presets[kind]!, back = x.grants.includes('authorization_code');
  return <><Radios label={tr`Type`} name={name + '-kind'} value={kind} set={set} of={Object.entries(presets).map(([value, x]) => ({ value, label: x.label, note: x.note }))} />
    {back && <div className="field spaced"><label htmlFor={name + '-uris'}>{tr`Redirect URIs`}</label><textarea id={name + '-uris'} name={name + '-uris'} className="code-text" rows={3} placeholder="http://localhost:8081/callback" value={uris} onChange={ev => type(ev.target.value)} aria-describedby={name + '-note'} /><p className="small" id={name + '-note'}>{tr`Where people return after signing in: exact addresses, one per line. You can add them later.`}</p></div>}
    <Value name={name} value={{ kind, redirect_uris: back ? uris.split('\n').map(s => s.trim()).filter(Boolean) : [] }} /></>;
}
export async function newClient(app: App) {
  const c = await ask<NewClient>({
    title: tr`Add a client to ${app.name}`, submit: tr`Create client`, wide: true, form: [{ name: 'client_name', label: tr`Name`, required: true, max: 100, placeholder: tr`Website`, help: tr`People see it when they are asked for consent.` }, { name: 'how', label: tr`Type`, type: 'own', parts: true, view: (c: Common) => <How {...c} /> },
      { name: 'trusted', label: tr`First-party: skip the consent page`, type: 'check', help: tr`For applications of this organization.` }],
    run: v => {
      const x = presets[v.how.kind]!, uris: string[] = v.how.redirect_uris;
      return api('POST', p`applications/${app.id}/clients`, { client_name: v.client_name, redirect_uris: uris, token_endpoint_auth_method: x.auth, grant_types: x.grants, scopes: x.scopes, trusted: v.trusted || !!x.own,
        // Its pages are where people come back to, unless its settings say otherwise.
        ...(x.own && { login_origins: [...new Set(uris.map(u => { try { return new URL(u).origin; } catch { return u; } }))] }) });
    },
  });
  if (c?.client_secret) await reveal(tr`Client secret`, tr`Copy it now: it is not shown again. The next page has the other settings for your code.`, c.client_secret);
  if (c) go('apps', app.slug, 'clients', c.client_id);
}

function Clients({ app, may }: { app: App; may: May }) {
  const q = useData(() => get<Paged<Client>>(p`applications/${app.id}/clients`), app.id);
  if (!q.data) return <Wait on={q} />;
  const list = q.data.items, add = may('clients.write') && <Button tone="primary" icon="plus" onClick={() => newClient(app)}>{tr`Add client`}</Button>;
  return <Panel title={tr`Clients`} note={tr`A client is what connects: one for the website, one for the mobile app, one for a nightly job.`} actions={add}>
    <Table name={tr`Clients`} rows={list} text={c => c.settings.client_name} none={<Empty icon="keys" title={tr`No clients yet`} action={add}>{tr`The first client connects ${app.name} to Wardreeve.`}</Empty>} menu={c => [{ name: tr`Connect your code`, icon: 'terminal', to: at('apps', app.slug, 'clients', c.client_id) }, ...doings(app, c, may)]} cols={[[tr`Client`, c => <Lead note={kindOf(c.settings)}><Link to={['apps', app.slug, 'clients', c.client_id]}>{c.settings.client_name}</Link></Lead>, c => c.settings.client_name],
      [tr`Authenticates with`, c => auths[c.settings.token_endpoint_auth_method] ?? c.settings.token_endpoint_auth_method], [tr`Status`, c => <Enabled c={c} />, c => +c.enabled], [tr`Last used`, c => <When at={c.last_used_at} />, c => c.last_used_at ?? ''], [tr`Created`, c => <When at={c.created_at} />, c => c.created_at]]} />
  </Panel>;
}

/** The settings most clients need. Empty means the default, so empty ones are left out. */
const clientSections = (s: Settings) => [
  { title: tr`General`, fields: [{ name: 'client_name', label: tr`Name`, value: s.client_name, required: true, max: 100 }, { name: 'client_uri', label: tr`Home page`, type: 'url' as const, value: s.client_uri, help: tr`The account page leads back there.` }, { name: 'trusted', label: tr`First-party: skip the consent page`, type: 'check' as const, value: s.trusted }] },
  { title: tr`Redirect URIs`, note: tr`Exact addresses, one per line. People are sent nowhere else.`, fields: [{ name: 'redirect_uris', label: tr`After signing in`, type: 'lines' as const, value: s.redirect_uris }, { name: 'post_logout_redirect_uris', label: tr`After signing out`, type: 'lines' as const, value: s.post_logout_redirect_uris, rows: 2 }] },
  { title: tr`Authentication`, note: tr`How the client proves itself, and what it may do.`, fields: [{ name: 'token_endpoint_auth_method', label: tr`Authenticates with`, type: 'select' as const, value: s.token_endpoint_auth_method, options: choices(Object.fromEntries(Object.entries(auths).filter(([k]) => k === 'none' || k.startsWith('client_secret') || k === s.token_endpoint_auth_method))), help: tr`Better than a secret is a proof of the platform, a key or a certificate: see “Credentials”.` }, { name: 'grant_types', label: tr`Allowed grants`, type: 'checks' as const, value: s.grant_types, options: choices(grantNames) }, { name: 'scopes', label: tr`Allowed scopes`, type: 'lines' as const, value: s.scopes, rows: 4, help: tr`One per line.` }] },
  { title: tr`Tokens and sessions`, fields: [{ name: 'min_aal', label: tr`Two-factor authentication`, type: 'select' as const, value: s.min_aal ?? 0, options: [{ value: 0, label: tr`As the application demands` }, { value: 2, label: tr`Always required` }] }, { name: 'access_token_minutes', label: tr`Access tokens last`, unit: tr`minutes`, placeholder: tr`Default`, type: 'number' as const, value: s.access_token_minutes }, { name: 'refresh_max_days', label: tr`People stay signed in for at most`, unit: tr`days`, placeholder: tr`Default`, type: 'number' as const, value: s.refresh_max_days },
    { name: 'roles_in_tokens', label: tr`Include roles in access tokens`, type: 'check' as const, value: s.roles_in_tokens }, { name: 'claims', label: tr`Attributes in tokens`, type: 'lines' as const, rows: 2, value: Object.entries(s.claims ?? {}).map(([k, v]) => k + ' = ' + v), placeholder: tr`department = department`, help: tr`One per line: the claim, “=”, and the attribute of the person. The application learns them with the scope “profile”.` }, { name: 'claims_in_access_token', label: tr`Also in access tokens`, type: 'check' as const, value: s.claims_in_access_token, help: tr`As they were when the token was made.` }, { name: 'opaque_tokens', label: tr`Opaque access tokens`, type: 'check' as const, value: s.opaque_tokens, help: tr`Only this server can read them.` }, { name: 'require_pushed_authorization_requests', label: tr`Require pushed authorization requests (PAR)`, type: 'check' as const, value: s.require_pushed_authorization_requests }] },
  { title: tr`Own sign-in pages`, note: tr`Only for clients that sign people in on pages of their own, with the scope “login”.`, fields: [{ name: 'login_origins', label: tr`Origins of the sign-in pages`, type: 'lines' as const, value: s.login_origins, rows: 2, help: tr`The beginnings of their addresses, such as https://app.example.com. Passkeys work only there.` }, { name: 'initiate_login_uri', label: tr`Address that begins a sign-in`, type: 'url' as const, value: s.initiate_login_uri, help: tr`People go on there after they registered or recovered their account.` }, { name: 'link_uri', label: tr`Address for links in emails`, type: 'url' as const, value: s.link_uri, help: tr`Where people arrive with a link for a new password or an invitation.` }] },
  { title: tr`Sign-out`, fields: [{ name: 'backchannel_logout_uri', label: tr`Back-channel logout address`, type: 'url' as const, value: s.backchannel_logout_uri, help: tr`The server calls it when a session ends.` }] },
];
function merged(s: Settings, v: Record<string, any>) {
  const now: Record<string, any> = { ...s, ...v, min_aal: Number(v.min_aal), claims: Object.fromEntries((v.claims as string[]).map(l => l.split('=').map(x => x.trim()))) };
  if (!v.claims.length) delete now.claims;
  for (const k in v) if (!now[k] || Array.isArray(now[k]) && !now[k].length) delete now[k];
  return now;
}

type Way = { label: string; note: string; ask: { key: string; label: string; placeholder?: string; help?: string; optional?: boolean; long?: boolean }[] };
/** How a program proves itself without a secret, and what has to be known for that. */
const ways: Record<string, Way> = {
  github: { label: 'GitHub Actions', note: tr`Jobs of one repository, on one branch or in one environment.`, ask: [{ key: 'repo', label: tr`Repository`, placeholder: 'acme/shop' }, { key: 'ref', label: tr`Branch or environment`, placeholder: 'main', help: tr`A branch by its name, an environment as “environment:production”.` }, { key: 'ids', label: tr`IDs of owner and repository (optional)`, optional: true, placeholder: '1234/5678', help: tr`Needed for repositories that were made, renamed or moved after 15 July 2026: GitHub writes both into its tokens. They also keep out whoever takes over a name.` }] },
  gitlab: { label: 'GitLab CI', note: tr`Jobs of one project, on one branch.`, ask: [{ key: 'repo', label: tr`Project`, placeholder: 'acme/shop' }, { key: 'ref', label: tr`Branch`, placeholder: 'main' }, { key: 'ids', label: tr`Project ID (optional)`, optional: true, placeholder: '5678', help: tr`Keeps out whoever takes over the name.` }, { key: 'server', label: tr`Address of GitLab (optional)`, optional: true, placeholder: 'https://gitlab.com' }] },
  kubernetes: { label: 'Kubernetes', note: tr`Pods with one service account.`, ask: [{ key: 'namespace', label: tr`Namespace`, placeholder: 'shop' }, { key: 'account', label: tr`Service account of the pods`, placeholder: 'api' }, { key: 'issuer', label: tr`Issuer of the cluster`, placeholder: 'https://kubernetes.default.svc', help: tr`This command shows it, and the address of the keys: kubectl get --raw /.well-known/openid-configuration` }, { key: 'keys', label: tr`Address of its keys`, placeholder: 'https://cluster.example.com/openid/v1/jwks', help: tr`Wardreeve has to reach it.` }] },
  other: { label: tr`Another platform`, note: tr`Whatever signs tokens for its programs, such as SPIFFE.`, ask: [{ key: 'subject', label: tr`Subject`, placeholder: 'spiffe://example.com/api', help: tr`Exactly as “sub” in the token.` }, { key: 'issuer', label: tr`Issuer (empty if the tokens name none)`, optional: true }, { key: 'keys', label: tr`Address of its keys`, placeholder: 'https://example.com/keys' }, { key: 'audience', label: tr`Audience (optional)`, optional: true, placeholder: issuer, help: tr`For whom the tokens are. Best is the address of this organization.` }] },
  key: { label: tr`A key of its own`, note: tr`The program keeps a private key and signs with it.`, ask: [{ key: 'key', label: tr`Public key`, long: true, help: tr`The address where the program shows its public keys, or the key itself as JSON (JWK). Never the private one.` }] },
  certificate: { label: tr`A client certificate`, note: tr`From an authority that this server trusts for clients.`, ask: [{ key: 'name', label: tr`Name in the certificate`, placeholder: 'api.example.com', help: tr`A DNS name, an address such as spiffe://example.com/api, or the whole subject, such as CN=api,O=Example.` }] },
};
function Without({ name, s }: Common & { s: Settings }) {
  const [way, set] = useState('github'), [all, type] = useState<Record<string, string>>({}), fields = ways[way]!.ask, v = Object.fromEntries(fields.map(f => [f.key, all[way + f.key] ?? ''])), missing = fields.find(f => !f.optional && !v[f.key]!.trim());
  let value: unknown, problem = missing && tr`“${missing.label}” is required.`;
  if (!missing) try { value = proof(way, v, issuer); } catch { problem = tr`The key is not valid JSON.`; }
  if (!problem && v.repo && !/^[^/\s]+\/\S+$/.test(v.repo.trim())) problem = tr`Write owner and name, such as acme/shop.`;
  if (!problem && way === 'github' && v.ids && !/^\s*\d+\s*\/\s*\d+\s*$/.test(v.ids)) problem = tr`Write both numbers, such as 1234/5678.`;
  const left = value && !problem ? trusted(withProof(s, value as object) as Settings).map(x => x.who) : undefined, gone = left ? trusted(s).filter(x => !left.includes(x.who)) : [];
  return <><Radios label={tr`Where the program runs`} name={name + '-way'} value={way} set={set} of={Object.entries(ways).map(([value, w]) => ({ value, label: w.label, note: w.note }))} />
    {fields.map(f => { const id = name + '-' + way + f.key, common = { id, value: v[f.key], onChange: (ev: { target: { value: string } }) => type({ ...all, [way + f.key]: ev.target.value }), placeholder: f.placeholder, spellCheck: false, autoComplete: 'off', 'aria-describedby': f.help && id + 'h' };
      return <div key={id} className="field spaced"><label htmlFor={id} className={f.optional ? undefined : 'required'}>{f.label}</label>{f.long ? <textarea className="code-text" rows={4} {...common} /> : <input {...common} />}{f.help && <p className="small" id={id + 'h'}>{f.help}</p>}</div>; })}
    {gone.length > 0 && <p className="warning" role="status">{tr`This stops working: ${gone.map(x => x.what + ' (' + x.who + ')').join(comma)}.`}</p>}
    <Value name={name} value={value} problem={problem} /></>;
}
/** Everything by which a client that has no secret is recognised now, with the settings that remain without it. */
function trusted(s: Settings): { what: string; who: string; rest: Partial<Settings> }[] {
  const way = s.token_endpoint_auth_method;
  if (way !== 'private_key_jwt') return way === 'tls_client_auth' ? [{ what: ways.certificate!.label, who: (s.tls_client_auth_san || s.tls_client_auth_subject_dn)!, rest: {} }] : [];
  return [...(s.workloads ?? []).map((w, i) => ({ what: w.issuer === 'https://token.actions.githubusercontent.com' ? 'GitHub Actions' : w.issuer || w.jwks_uri, who: w.subject, rest: { workloads: s.workloads!.filter((_, n) => n !== i) } })),
    ...(s.jwks_uri ? [{ what: ways.key!.label, who: s.jwks_uri, rest: { jwks_uri: '' } }] : []), ...(s.jwks ? [{ what: ways.key!.label, who: tr`Entered here`, rest: { jwks: undefined } }] : [])];
}

/** What one can do with a client, in its row and on its page. */
function doings(app: App, c: Client, may: May) {
  const path = p`applications/${app.id}/clients/${c.client_id}`, name = c.settings.client_name;
  if (!may('clients.write')) return [];
  return [c.enabled ? { name: tr`Disable`, icon: 'power' as const, run: () => sureThen(tr`Disable ${name}?`, <>{tr`Its tokens stop working at once. You can enable it again.`} {lasting}</>, tr`Disable`, () => api('PATCH', path, { enabled: false }), tr`${name} is disabled.`) } : { name: tr`Enable`, icon: 'power' as const, run: () => act(() => api('PATCH', path, { enabled: true }), tr`${name} is enabled.`) },
    { name: tr`Delete`, icon: 'trash' as const, danger: true, run: async () => { if (await sure(tr`Delete ${name}?`, tr`Whatever uses it stops working.`, tr`Delete`, () => api('DELETE', path), tr`The client was deleted.`)) { go('apps', app.slug, 'clients'); refresh(); } } }];
}

function OneClient({ app, may, id, part = '', up }: { app: App; may: May; id: string; part?: string; up: [string, ...string[]][] }) {
  const path = p`applications/${app.id}/clients/${id}`, q = useData(() => get<Client>(path), id), dev = technical.use();
  if (!q.data) return <><Head title={tr`Client`} up={up} /><Wait on={q} /></>;
  const c = q.data, s = c.settings, write = may('clients.write'), hidden = s.token_endpoint_auth_method.startsWith('client_secret');
  const secret = async () => {
    const v = await ask({ title: tr`Create a new client secret`, text: tr`The old secret keeps working for a while, so that you can change it everywhere.`, submit: tr`Create secret`, form: [{ name: 'overlap_minutes', label: tr`The old one works for`, unit: tr`minutes`, type: 'number', value: 1440, help: tr`A day has 1440. With 0 it stops at once.` }], run: v => api('POST', path + '/secret', v) });
    if (v) { await reveal(tr`Client secret`, tr`Copy it now: it is not shown again.`, v.client_secret); refresh(); }
  };
  const without = () => askThen({ title: tr`Sign in without a secret`, wide: true, submit: tr`Save`, done: tr`The program can sign in without a secret now.`, text: hidden ? tr`A secret can be copied, and has to be changed. What the platform signs for a program ends by itself. The secrets of this client stop working at once.` : tr`Whoever proves one of these is this client.`,
    form: [{ name: 'proof', label: tr`Where the program runs`, type: 'own', parts: true, view: (c: Common) => <Without {...c} s={s} /> }], run: v => api('PATCH', path, { settings: change(s, withProof(s, v.proof)) }, undefined, c) });
  const back = async () => {
    const v = await sure(tr`Use a secret again?`, tr`What is trusted now stops working at once. You see the new secret once.`, tr`Use a secret`, () => api('POST', path + '/secret', { overlap_minutes: 0, token_endpoint_auth_method: 'client_secret_basic' }));
    if (v) { await reveal(tr`Client secret`, tr`Copy it now: it is not shown again.`, v.client_secret); refresh(); }
  };
  const json = () => askThen({ title: tr`All settings of ${s.client_name}`, wide: true, text: tr`Everything a client can be set to, as in the API.`, form: [{ name: 'settings', label: tr`Settings`, type: 'json', rows: 22, value: s }], run: v => api('PATCH', path, { settings: change(s, v.settings) }, undefined, c), done: tr`The settings were saved.` });
  const views: Record<string, () => ReactNode> = {
    '': () => <Connect app={app} client={c} />,
    settings: () => <Sheet key={JSON.stringify(s)} disabled={!write || !!s.document_until} text={tr`Your changes to the client are not saved.`} of={clientSections(s)} run={v => api('PATCH', path, { settings: change(s, merged(s, v)) }, undefined, c)} />,
    credentials: () => <><Panel title={tr`Client ID`} note={tr`Public. It names the client in every request.`}><Copyable label={tr`Client ID`} text={c.client_id} /></Panel>
      <Panel title={trusted(s).length && !hidden ? tr`Sign in without a secret` : tr`Client secrets`} note={hidden ? tr`Only a fingerprint is kept, so an existing secret cannot be shown again.` : undefined} actions={write && !s.document_until && (hidden ? <><Button onClick={without}>{tr`Sign in without a secret`}</Button><Button icon="refresh" onClick={secret}>{tr`New secret`}</Button></> : s.token_endpoint_auth_method !== 'none' && <><Button onClick={back}>{tr`Use a secret`}</Button><Button icon="plus" onClick={without}>{tr`Add`}</Button></>)}>
        {hidden ? <Table name={tr`Secrets`} rows={c.secrets} none={tr`There is no secret.`} cols={[[tr`Secret`, x => <code>…{x.hint}</code>], [tr`Created`, x => <When at={x.created_at} />], [tr`Expires`, x => <When at={x.expires_at} />]]} /> : trusted(s).length ? <Table name={tr`Trusted`} rows={trusted(s)} none="" cols={[[tr`Proves itself with`, x => x.what], [tr`Name`, x => <code>{x.who}</code>]]} menu={x => [write && !s.document_until && trusted(s).length > 1 && { name: tr`Remove`, icon: 'trash', danger: true, run: () => sureThen(tr`Remove this?`, tr`Whoever signs in with it stops working.`, tr`Remove`, () => api('PATCH', path, { settings: change(s, { ...s, ...x.rest }) }, undefined, c), tr`The settings were saved.`) }]} /> : <p className="none">{tr`This client uses no secret. It authenticates with: ${(auths[s.token_endpoint_auth_method] ?? s.token_endpoint_auth_method).toLowerCase()}.`}</p>}</Panel>
      <Panel title={tr`Permissions`}><Facts list={[[tr`Can`, s.grant_types.map(g => grantNames[g] ?? standard(g)).join(comma)], [tr`Scopes`, <Scopes of={s.scopes} />], !!c.service_account_id && [tr`Acts as`, <Named of={{ type: 'user', id: c.service_account_id }} />], [tr`Consent page`, s.document_until ? tr`Shown every time` : s.trusted ? tr`Skipped` : tr`Shown`], s.document_until && [tr`Described at`, c.client_id], s.bound_tokens && [tr`Tokens bound by`, s.bound_tokens]]} /></Panel></>,
  }, now = views[part] ? part : '';
  return <>
    <Head title={s.client_name} state={<Enabled c={c} />} lead={kindOf(s)} up={up} tabs={{ now: now || id, list: [[tr`Connect`, 'apps', app.slug, 'clients', id], [tr`Settings`, 'apps', app.slug, 'clients', id, 'settings'], [tr`Credentials`, 'apps', app.slug, 'clients', id, 'credentials']] }}>
      <Menu label={tr`More actions for the client`} items={[dev && write && { name: tr`Edit as JSON`, icon: 'terminal', run: json }, write && hidden && { name: tr`New secret`, icon: 'refresh', run: secret }, ...doings(app, c, may)]} /></Head>
    {!app.active_version && now === '' && <p className="warning">{tr`No policies are published, so every request about ${app.name} is denied. ${<Link to={['apps', app.slug, 'policies']}>{tr`Write policies`}</Link>}`}</p>}
    {views[now]!()}<Technical of={{ 'Client ID': c.client_id, 'Service account': c.service_account_id, Settings: s }} />
  </>;
}

// ------------------------------------------------------------------ relationships and decisions

const on = (d: LoggedDecision) => refOf(d.object) ?? { type: '', id: d.object };

function Relations({ app, may, search = '' }: { app: App; may: May; search?: string }) {
  const r = refOf(search), q = useModels(), mine = q.data?.filter(x => x.app.id === app.id) ?? [], types = Object.keys(mine[0]?.model.types ?? {}).sort().map(t => app.slug + '.' + t);
  const path = p`applications/${app.id}/relations`, write = may('relations.write');
  const add = () => askThen({
    title: tr`Add a relationship`, submit: tr`Add`, wide: true, done: tr`The relationship was added.`, form: [{ name: 'said', label: tr`Relationship`, type: 'own', parts: true, view: (c: Common) => <Relationship {...c} all={mine} /> }, { name: 'expires_at', label: tr`Ends on (optional)`, type: 'when' }],
    run: v => api('POST', path, { add: [{ ...v.said, expires_at: v.expires_at }] }),
  });
  const away = (l: Tuple[]) => sureThen(l.length === 1 ? tr`Remove this relationship?` : trn(l.length, 'Remove # relationship?', 'Remove # relationships?'), l.length === 1 ? <><Said of={l[0]!} /><br />{tr`This ends at once.`}</> : tr`The access they give ends at once.`, tr`Remove`, () => api('POST', path, { remove: l }), trn(l.length, '# relationship was removed.', '# relationships were removed.'));
  const button = write && types.length > 0 && <Button tone="primary" icon="plus" onClick={add}>{tr`Add relationship`}</Button>;
  return <Panel title={tr`Relationships`} note={tr`Who is what to which object, such as “Ana is editor of Budget”. Your application normally keeps these up to date through the API.`} actions={button}>
    {q.data && !types.length ? <Empty icon="explorer" title={tr`No model is active`} action={<Go to={['apps', app.slug, 'policies']}>{tr`Write policies`}</Go>}>{tr`Relationships need a published model that says which kinds of objects there are.`}</Empty> : <>
      {types.length > 0 && <Around key={search} types={types} given={r} show={(t, id) => go('apps', app.slug, 'relations', ...(id ? [t + ':' + id] : []))} />}
      <Pages<Tuple> path={path} query={r && { object_type: r.type, object_id: r.id }} name={tr`Relationships`} none={<Empty icon="explorer" title={r ? tr`Nothing is related to it` : tr`No relationships yet`} action={button}>{!r && tr`They appear once your application writes them, or you add one.`}</Empty>} bulk={[write && { name: tr`Remove`, danger: true, run: away }]} cols={[[tr`Relationship`, t => <Said of={t} />], [tr`Expires`, t => <When at={t.expires_at} />], [tr`Added by`, t => <Source of={t.source} />]]}
        menu={t => [{ name: tr`Show as a graph`, icon: 'explorer', to: at('explorer', 'graph', t.object.type, t.object.id) }, write && { name: tr`Remove`, icon: 'trash', danger: true, run: () => away([t]) }]} /></>}
  </Panel>;
}
/** Only what is around one thing. */
function Around({ types, given, show }: { types: string[]; given?: { type: string; id: string }; show: (type: string, id?: string) => void }) {
  const [type, set] = useState(given && types.includes(given.type) ? given.type : types[0]!);
  return <div className="toolbar"><select aria-label={tr`Type of object`} value={type} onChange={ev => set(ev.target.value)}>{types.map(t => <option key={t} value={t}>{capital(kindWord(t))}</option>)}</select>
    <div className="filter"><Select key={type} id="which" name="" label={tr`Which ${kindWord(type)}`} from={objects(type, true)} placeholder={tr`Any ${kindWord(type)}`} value={given?.type === type ? given.id : undefined} change={id => (id || given) && show(type, id)} /></div></div>;
}

function Decisions({ app, result = '' }: { app: App; result?: string }) {
  const show = (d: LoggedDecision) => inspect(plain(d.action), <><Facts list={[[tr`Result`, <State of={d.result} />], [tr`Reason`, reasonOf(d.reason)], [tr`Time`, <When at={d.at} />], [tr`Person or service`, <Named of={{ type: 'user', id: d.principal }} />], [tr`Object`, <Thing of={on(d)} />], !!d.policy_version && [tr`Policies`, tr`Version ${d.policy_version}`]]} />
    <p className="below-it"><Go to={['explorer', 'check', d.principal, on(d).type, on(d).id, d.action]} icon="explorer">{tr`Check it again now`}</Go></p>{!!d.request && <><h3>{tr`The request`}</h3><Json of={d.request} /></>}</>);
  return <Panel title={tr`Decisions`} note={tr`What was asked and answered. Denied requests are always recorded; the organization’s settings say whether allowed ones and their details are too.`}>
    <div className="toolbar"><Segments label={tr`Result`} now={result} list={[['', tr`All`], ['allow', tr`Allowed`], ['deny', tr`Denied`], ['indeterminate', tr`No decision`]].map(([k, name]) => [k!, name!, at('apps', app.slug, 'decisions', ...(k ? [k] : []))])} /></div>
    <Pages<LoggedDecision> path={p`applications/${app.id}/decisions`} query={{ result }} name={tr`Decisions`} none={<Empty icon="explorer" title={tr`No decisions recorded`}>{result ? tr`None has this result.` : tr`They appear once ${app.name} asks for access decisions.`}</Empty>} cols={[[tr`Person or service`, d => <span className="name"><Named of={{ type: 'user', id: d.principal }} /></span>], [tr`Request`, d => <>{plain(d.action)} <Thing of={on(d)} /><ID of={d.action} /></>],
      [tr`Result`, d => <Lead note={reasonOf(d.reason)}><State of={d.result} /></Lead>], [tr`Time`, d => <When at={d.at} />], ['', d => <Button tone="quiet" onClick={() => { show(d); }}>{tr`Details`}</Button>]]} />
  </Panel>;
}
