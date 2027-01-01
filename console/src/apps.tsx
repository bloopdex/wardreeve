// Applications: registering them, their clients, relationships, and what was decided about them.
import { useState, type ReactNode } from 'react';
import { api, at, can, canAll, change, get, go, kindWord, p, plain, refresh, slug as short, technical, useData, wrong, type Paged } from './lib';
import type { App, Client, LoggedDecision, NewClient, Settings, Tuple } from './types';
import { Scopes, Source } from './account';
import { Connect } from './developers';
import { reasonOf } from './explorer';
import { Icon } from './icons';
import { ID, Named, Thing, refOf } from './names';
import { Relationship, Said } from './relations';
import { Select, Value, objects, useModels, type Common } from './select';
import { Studio, Versions } from './studio';
import { Ago, Avatar, Button, Copyable, Empty, Facts, Figure, Go, Head, Json, Lead, Link, Menu, Pages, Panel, Radios, Segments, Setting, Sheet, Tag, Technical, Table, Wait, When, act, ask, askThen, inspect, many, reveal, State, sure, sureThen, type TabList } from './ui';

export type May = (x: string) => boolean;

export function Applications([slug, part = '', id, more]: string[]) {
  return slug ? <OneApplication slug={slug} part={part} id={id} more={more} /> : <List />;
}

const mark = (a: App) => <Avatar name={a.name} kind="app" />;
export async function newApplication() {
  const a = await ask<App>({
    title: 'Create an application', submit: 'Create application', done: 'The application was created.', run: v => {
      const slug = v.slug || short(v.name);
      if (!slug) throw wrong('Enter a short name of lower-case letters.');
      return api('POST', 'applications', { name: v.name, slug, settings: { require_assignment: v.require_assignment } });
    },
    form: [{ name: 'name', label: 'Name', required: true, max: 100, placeholder: 'Customer portal' }, { name: 'slug', label: 'Short name (optional)', placeholder: 'customer-portal', help: 'Lower-case letters, digits and -. Policies and your code use it, such as docs.document. Made from the name if you leave it empty, and it cannot be changed later.' },
      { name: 'require_assignment', label: 'Only people with a role in it may sign in', type: 'check' }],
  });
  if (a) go('apps', a.slug);
}

function List() {
  const button = canAll('tenant:applications.write') && <Button tone="primary" icon="plus" onClick={newApplication}>New application</Button>, q = useData(() => get<Paged<App>>('applications'));
  return <>
    <Head title="Applications" lead="Everything people sign in to and everything that asks for access decisions.">{button}</Head>
    {!q.data ? <Wait on={q} /> : <Table name="Applications" rows={q.data.items} text={a => a.name + ' ' + a.slug} none={<Empty icon="apps" title="No applications yet" action={button}>{button ? 'Create one, add a client, and copy the settings into your code. That takes a few minutes.' : 'There are no applications that you may see.'}</Empty>}
      menu={a => [{ name: 'Open', icon: 'arrow', to: at('apps', a.slug) }, { name: 'Clients', icon: 'keys', to: at('apps', a.slug, 'clients') }, { name: 'Policies', icon: 'edit', to: at('apps', a.slug, 'policies') }, { name: 'Settings', icon: 'settings', to: at('apps', a.slug, 'settings') }]} cols={[
        ['Application', a => <Lead mark={mark(a)} note={a.slug}><Link to={['apps', a.slug]}>{a.name}</Link></Lead>, a => a.name], ['Policies', a => a.active_version ? <Tag tone="good">{'Version ' + a.active_version}</Tag> : <Tag tone="warn">Not published</Tag>, a => a.active_version ?? 0], ['Open to', a => a.settings.require_assignment ? 'People with a role in it' : 'Everyone here'], ['Created', a => <When at={a.created_at} />, a => a.created_at]]} />}
  </>;
}

function OneApplication({ slug, part, id, more }: { slug: string; part: string; id?: string; more?: string }) {
  const q = useData(() => get<App>(p`applications/${slug}`), slug);
  if (!q.data) return <><Head title="Application" up={['Applications', 'apps']} /><Wait on={q} /></>;
  const app = q.data, may: May = x => can('application:' + x, 'application:' + app.id), up: [string, ...string[]][] = [['Applications', 'apps'], [app.name, 'apps', slug]];
  if (part === 'clients' && id) return <OneClient key={id} app={app} may={may} id={id} part={more} up={[...up, ['Clients', 'apps', slug, 'clients']]} />;
  if (part === 'policies' && id) return <Studio key={id} app={app} may={may} id={id} up={[...up, ['Policies', 'apps', slug, 'policies']]} />;
  const views: Record<string, () => ReactNode> = { '': () => <Summary app={app} may={may} />, clients: () => <Clients app={app} may={may} />, policies: () => <Versions app={app} may={may} />, relations: () => <Relations app={app} may={may} search={id} />, decisions: () => <Decisions app={app} result={id} />, settings: () => <AppSettings app={app} may={may} /> }, now = views[part] ? part : '';
  const tabs: TabList = { now: now || slug, list: [['Overview', 'apps', slug], ['Clients', 'apps', slug, 'clients'], ['Policies', 'apps', slug, 'policies'], may('relations.read') && ['Relationships', 'apps', slug, 'relations'], may('decisions.explain') && ['Decisions', 'apps', slug, 'decisions'], ['Settings', 'apps', slug, 'settings']] };
  return <><Head title={app.name} mark={<Avatar name={app.name} kind="app" big />} up={['Applications', 'apps']} lead={app.slug} state={app.active_version ? undefined : <Tag tone="warn">Setup not finished</Tag>} tabs={tabs} />{views[now]!()}</>;
}

/** What one wants to know first: is it connected, what answers its questions, and what was asked last. */
function Summary({ app, may }: { app: App; may: May }) {
  const see = may('decisions.explain'), q = useData(() => Promise.all([get<Paged<Client>>(p`applications/${app.id}/clients`), see ? get<Paged<LoggedDecision>>(p`applications/${app.id}/decisions`, { limit: 6 }) : null]), app.id), to = (...x: string[]) => ['apps', app.slug, ...x];
  if (!q.data) return <Wait on={q} />;
  const [{ items: clients }, decisions] = q.data, last = decisions?.items ?? [], done = [true, clients.length > 0, !!app.active_version], step = (i: number, title: string, note: ReactNode, action: ReactNode) => <li className={done[i] ? 'done' : undefined}><span className="n" aria-hidden="true">{done[i] ? <Icon name="ok" /> : i + 1}</span><div><strong>{title}</strong>{done[i] && <span className="sr"> (done)</span>}{!done[i] && <p>{note}</p>}</div>{!done[i] && action}</li>;
  return <>
    {done.includes(false) && <Panel title="Finish setting up" note={'Until policies are published, every request about ' + app.name + ' is denied.'}><ol className="todo">
      {step(0, 'Create the application', '', null)}
      {step(1, 'Add a client', 'It gives your website, app or service the credentials to connect.', may('clients.write') && <Button tone="primary" onClick={() => newClient(app)}>Add client</Button>)}
      {step(2, 'Publish policies', 'Say who may do what. You start from a small example that works.', may('policies.write') && <Go to={to('policies', 'new')} tone={clients.length ? 'primary' : undefined}>Write policies</Go>)}</ol></Panel>}
    <div className="figures"><Figure label="Clients" value={clients.length} note={clients.length ? clients.filter(c => c.enabled).length + ' enabled' : 'None yet'} to={to('clients')} />
      <Figure label="Active policies" value={app.active_version ? 'Version ' + app.active_version : 'None'} note={app.active_version ? 'Answers every request' : 'Everything is denied'} to={to('policies')} />
      <Figure label="Who can sign in" value={app.settings.require_assignment ? 'Assigned' : 'Everyone'} note={app.settings.require_assignment ? 'Only people with a role in it' : 'Anyone in the organization'} to={to('settings')} />
      <Figure label="Two-factor sign-in" value={(app.settings.min_aal ?? 0) > 1 ? 'Required' : 'Default'} note={(app.settings.min_aal ?? 0) > 1 ? 'For everyone, every time' : 'As the organization demands'} to={to('settings')} /></div>
    <div className="split">
      <Panel title="Clients" actions={clients.length > 0 && <Go tone="quiet" to={to('clients')}>View all</Go>}>{clients.length ? <ul className="rows">{clients.slice(0, 5).map(c => <li key={c.client_id}><Icon name="keys" /><Lead note={kindOf(c.settings)}><Link to={to('clients', c.client_id)}>{c.settings.client_name}</Link></Lead><Enabled c={c} /></li>)}</ul> : <Empty>Clients appear here once you add one.</Empty>}</Panel>
      {decisions && <Panel title="Recent decisions" actions={last.length > 0 && <Go tone="quiet" to={to('decisions')}>View all</Go>}>{last.length ? <ul className="rows">{last.map((d, i) => <li key={i}><Lead note={<><Named of={{ type: 'user', id: d.principal }} /> · <Ago at={d.at} /></>}>{plain(d.action)} <Thing of={on(d)} /></Lead><State of={d.result} /></li>)}</ul> : <Empty>Denied requests appear here. Allowed ones too, if the organization’s settings record them.</Empty>}</Panel>}
    </div><Technical of={{ ID: app.id, Settings: app.settings }} /></>;
}

function AppSettings({ app: a, may }: { app: App; may: May }) {
  const remove = async () => { if (await sure('Delete ' + a.name + '?', 'Its clients, policies and relationships are erased. Applications that sign in through it stop working.', 'Delete application', () => api('DELETE', p`applications/${a.id}`), a.name + ' was deleted.')) go('apps'); };
  return <><Sheet key={JSON.stringify(a)} disabled={!may('write')} text="Your changes to the application are not saved." run={({ name, audience, hosts, open, ...s }) => api('PATCH', p`applications/${a.id}`, { name, ...(audience && { audience }), settings: { ...s, min_aal: Number(s.min_aal), published_clients: hosts.length || open.length ? { hosts, scopes: open } : null } }, undefined, a)} of={[
    { title: 'General', fields: [{ name: 'name', label: 'Name', value: a.name, required: true, max: 100 }, { name: 'audience', label: 'Audience', value: a.audience, help: 'Access tokens name it as their recipient, usually the address of the application’s API.' }] },
    { title: 'Sign-in', note: 'On top of the sign-in rules of the organization.', fields: [{ name: 'require_assignment', label: 'Only people with a role in it may sign in', type: 'check', value: a.settings.require_assignment },
      { name: 'min_aal', label: 'Two-factor authentication', type: 'select', value: a.settings.min_aal ?? 0, options: [{ value: 0, label: 'As the organization demands' }, { value: 2, label: 'Always required' }] }] },
    { title: 'Clients that nobody registers', note: 'For assistants and other programs that use this application’s API or MCP server and describe themselves at an address on the web. People are asked every time. Empty: only registered clients get in.', fields: [
      { name: 'hosts', label: 'Take clients from', type: 'lines', value: a.settings.published_clients?.hosts, rows: 2, placeholder: 'assistant.example.com', help: 'Host names, one per line. *.example.com means every host below it, and * any program of anybody.' },
      { name: 'open', label: 'Scopes they may ask for', type: 'lines', value: a.settings.published_clients?.scopes, rows: 3, placeholder: 'tools.use', help: 'One per line. The audience above has to be the address of the API, as people enter it.' }] },
    { title: 'Policy changes', fields: [{ name: 'four_eyes', label: 'Require approval by a second person', type: 'check', value: a.settings.four_eyes, help: 'Someone else has to approve a version before it can be published.' }] }]} />
    {canAll('tenant:applications.write') && <div className="after-sheet"><Setting title="Delete application" note="Erases its clients, policies and relationships."><Button tone="danger" onClick={remove}>Delete application</Button></Setting></div>}</>;
}

// ------------------------------------------------------------------ clients

const device = 'urn:ietf:params:oauth:grant-type:device_code', exchange = 'urn:ietf:params:oauth:grant-type:token-exchange';
const presets: Record<string, { label: string; note: string; auth: string; grants: string[]; scopes: string[]; own?: boolean }> = {
  web: { label: 'Website with a server', note: 'Signs people in and asks for decisions. The usual choice.', auth: 'client_secret_basic', grants: ['authorization_code', 'refresh_token', 'client_credentials'], scopes: ['openid', 'profile', 'email', 'offline_access', 'authz.check', 'authz.write'] },
  spa: { label: 'Browser or mobile app', note: 'Runs on the user’s device, without a server that could keep a secret.', auth: 'none', grants: ['authorization_code', 'refresh_token'], scopes: ['openid', 'profile', 'email', 'offline_access'] },
  service: { label: 'Service or job', note: 'Acts for itself, without anybody signing in.', auth: 'client_secret_basic', grants: ['client_credentials'], scopes: ['authz.check', 'authz.write'] },
  own: { label: 'Website with its own sign-in pages', note: 'People never see a page of Wardreeve. Its server then handles their passwords, so only an owner can create it, for applications of this organization.', auth: 'client_secret_basic', grants: ['authorization_code', 'refresh_token', 'client_credentials'], scopes: ['openid', 'profile', 'email', 'offline_access', 'account', 'account.manage', 'login', 'authz.check', 'authz.write'], own: true },
  device: { label: 'Television or command line', note: 'People confirm the sign-in on another device.', auth: 'none', grants: [device, 'refresh_token'], scopes: ['openid', 'profile', 'offline_access'] },
  agent: { label: 'Decision agent', note: 'Decides beside the application from a copy of the policies.', auth: 'client_secret_basic', grants: ['client_credentials'], scopes: ['authz.check', 'authz.sync'] },
};
/** Which of these a client is, or nearly. */
const kindOf = (s: Settings) => s.document_until ? 'Describes itself, not registered' : presets[s.login_origins?.length ? 'own' : s.scopes.includes('authz.sync') ? 'agent' : s.grant_types.includes(device) ? 'device' : s.grant_types.includes('authorization_code') ? s.token_endpoint_auth_method === 'none' ? 'spa' : 'web' : 'service']!.label;
const grantNames: Record<string, string> = { authorization_code: 'Sign people in', refresh_token: 'Keep people signed in', client_credentials: 'Act for itself', [device]: 'Sign in on another device', [exchange]: 'Act on somebody’s behalf' };
const auths: Record<string, string> = { none: 'None: public client', client_secret_basic: 'Client secret', client_secret_post: 'Client secret, sent in the form', private_key_jwt: 'Private key', tls_client_auth: 'Certificate of an authority', self_signed_tls_client_auth: 'Self-signed certificate' };
/** The name that the standard has, for those who configure a library. */
const standard = (name: string) => name.replace('urn:ietf:params:oauth:grant-type:', '');
const choices = (of: Record<string, string>) => Object.entries(of).map(([value, label]) => ({ value, label: plain(label) + ' (' + standard(value) + ')' }));
const Enabled = ({ c }: { c: Client }) => c.enabled ? <Tag tone="good">Enabled</Tag> : <Tag tone="bad">Disabled</Tag>;

/** What kind of client it is, and what has to be known for that kind. */
function How({ name }: Common) {
  const [kind, set] = useState('web'), [uris, type] = useState(''), x = presets[kind]!, back = x.grants.includes('authorization_code');
  return <><Radios label="Type" name={name + '-kind'} value={kind} set={set} of={Object.entries(presets).map(([value, x]) => ({ value, label: x.label, note: x.note }))} />
    {back && <div className="field spaced"><label htmlFor={name + '-uris'}>Redirect URIs</label><textarea id={name + '-uris'} name={name + '-uris'} className="code-text" rows={3} placeholder="http://localhost:8081/callback" value={uris} onChange={ev => type(ev.target.value)} aria-describedby={name + '-note'} /><p className="small" id={name + '-note'}>Where people return after signing in: exact addresses, one per line. You can add them later.</p></div>}
    <Value name={name} value={{ kind, redirect_uris: back ? uris.split('\n').map(s => s.trim()).filter(Boolean) : [] }} /></>;
}
export async function newClient(app: App) {
  const c = await ask<NewClient>({
    title: 'Add a client to ' + app.name, submit: 'Create client', wide: true, form: [{ name: 'client_name', label: 'Name', required: true, max: 100, placeholder: 'Website', help: 'People see it when they are asked for consent.' }, { name: 'how', label: 'Type', type: 'own', parts: true, view: (c: Common) => <How {...c} /> },
      { name: 'trusted', label: 'First-party: skip the consent page', type: 'check', help: 'For applications of this organization.' }],
    run: v => {
      const x = presets[v.how.kind]!, uris: string[] = v.how.redirect_uris;
      return api('POST', p`applications/${app.id}/clients`, { client_name: v.client_name, redirect_uris: uris, token_endpoint_auth_method: x.auth, grant_types: x.grants, scopes: x.scopes, trusted: v.trusted || !!x.own,
        // Its pages are where people come back to, unless its settings say otherwise.
        ...(x.own && { login_origins: [...new Set(uris.map(u => { try { return new URL(u).origin; } catch { return u; } }))] }) });
    },
  });
  if (c?.client_secret) await reveal('Client secret', 'Copy it now: it is not shown again. The next page has the other settings for your code.', c.client_secret);
  if (c) go('apps', app.slug, 'clients', c.client_id);
}

function Clients({ app, may }: { app: App; may: May }) {
  const q = useData(() => get<Paged<Client>>(p`applications/${app.id}/clients`), app.id);
  if (!q.data) return <Wait on={q} />;
  const list = q.data.items, add = may('clients.write') && <Button tone="primary" icon="plus" onClick={() => newClient(app)}>Add client</Button>;
  return <Panel title="Clients" note="A client is what connects: one for the website, one for the mobile app, one for a nightly job." actions={add}>
    <Table name="Clients" rows={list} text={c => c.settings.client_name} none={<Empty icon="keys" title="No clients yet" action={add}>The first client connects {app.name} to Wardreeve.</Empty>} menu={c => [{ name: 'Connect your code', icon: 'terminal', to: at('apps', app.slug, 'clients', c.client_id) }, ...doings(app, c, may)]} cols={[['Client', c => <Lead note={kindOf(c.settings)}><Link to={['apps', app.slug, 'clients', c.client_id]}>{c.settings.client_name}</Link></Lead>, c => c.settings.client_name],
      ['Authenticates with', c => auths[c.settings.token_endpoint_auth_method] ?? c.settings.token_endpoint_auth_method], ['Status', c => <Enabled c={c} />, c => +c.enabled], ['Created', c => <When at={c.created_at} />, c => c.created_at]]} />
  </Panel>;
}

/** The settings most clients need. Empty means the default, so empty ones are left out. */
const clientSections = (s: Settings) => [
  { title: 'General', fields: [{ name: 'client_name', label: 'Name', value: s.client_name, required: true, max: 100 }, { name: 'client_uri', label: 'Home page', type: 'url' as const, value: s.client_uri, help: 'The account page leads back there.' }, { name: 'trusted', label: 'First-party: skip the consent page', type: 'check' as const, value: s.trusted }] },
  { title: 'Redirect URIs', note: 'Exact addresses, one per line. People are sent nowhere else.', fields: [{ name: 'redirect_uris', label: 'After signing in', type: 'lines' as const, value: s.redirect_uris }, { name: 'post_logout_redirect_uris', label: 'After signing out', type: 'lines' as const, value: s.post_logout_redirect_uris, rows: 2 }] },
  { title: 'Authentication', note: 'How the client proves itself, and what it may do.', fields: [{ name: 'token_endpoint_auth_method', label: 'Authenticates with', type: 'select' as const, value: s.token_endpoint_auth_method, options: choices(auths) }, { name: 'grant_types', label: 'Allowed grants', type: 'checks' as const, value: s.grant_types, options: choices(grantNames) }, { name: 'scopes', label: 'Allowed scopes', type: 'lines' as const, value: s.scopes, rows: 4, help: 'One per line.' }] },
  { title: 'Tokens and sessions', fields: [{ name: 'min_aal', label: 'Two-factor authentication', type: 'select' as const, value: s.min_aal ?? 0, options: [{ value: 0, label: 'As the application demands' }, { value: 2, label: 'Always required' }] }, { name: 'access_token_minutes', label: 'Access tokens last', unit: 'minutes', placeholder: 'Default', type: 'number' as const, value: s.access_token_minutes }, { name: 'refresh_max_days', label: 'People stay signed in for at most', unit: 'days', placeholder: 'Default', type: 'number' as const, value: s.refresh_max_days },
    { name: 'roles_in_tokens', label: 'Include roles in access tokens', type: 'check' as const, value: s.roles_in_tokens }, { name: 'claims', label: 'Attributes in tokens', type: 'lines' as const, rows: 2, value: Object.entries(s.claims ?? {}).map(([k, v]) => k + ' = ' + v), placeholder: 'department = department', help: 'One per line: the claim, “=”, and the attribute of the person. The application learns them with the scope “profile”.' }, { name: 'claims_in_access_token', label: 'Also in access tokens', type: 'check' as const, value: s.claims_in_access_token, help: 'As they were when the token was made.' }, { name: 'opaque_tokens', label: 'Opaque access tokens', type: 'check' as const, value: s.opaque_tokens, help: 'Only this server can read them.' }, { name: 'require_pushed_authorization_requests', label: 'Require pushed authorization requests (PAR)', type: 'check' as const, value: s.require_pushed_authorization_requests }] },
  { title: 'Own sign-in pages', note: 'Only for clients that sign people in on pages of their own, with the scope “login”.', fields: [{ name: 'login_origins', label: 'Origins of the sign-in pages', type: 'lines' as const, value: s.login_origins, rows: 2, help: 'The beginnings of their addresses, such as https://app.example.com. Passkeys work only there.' }, { name: 'initiate_login_uri', label: 'Address that begins a sign-in', type: 'url' as const, value: s.initiate_login_uri, help: 'People go on there after they registered or recovered their account.' }, { name: 'link_uri', label: 'Address for links in emails', type: 'url' as const, value: s.link_uri, help: 'Where people arrive with a link for a new password or an invitation.' }] },
  { title: 'Sign-out', fields: [{ name: 'backchannel_logout_uri', label: 'Back-channel logout address', type: 'url' as const, value: s.backchannel_logout_uri, help: 'The server calls it when a session ends.' }] },
];
function merged(s: Settings, v: Record<string, any>) {
  const now: Record<string, any> = { ...s, ...v, min_aal: Number(v.min_aal), claims: Object.fromEntries((v.claims as string[]).map(l => l.split('=').map(x => x.trim()))) };
  if (!v.claims.length) delete now.claims;
  for (const k in v) if (!now[k] || Array.isArray(now[k]) && !now[k].length) delete now[k];
  return now;
}

/** What one can do with a client, in its row and on its page. */
function doings(app: App, c: Client, may: May) {
  const path = p`applications/${app.id}/clients/${c.client_id}`, name = c.settings.client_name;
  if (!may('clients.write')) return [];
  return [c.enabled ? { name: 'Disable', icon: 'power' as const, run: () => sureThen('Disable ' + name + '?', 'Its tokens stop working at once. You can enable it again.', 'Disable', () => api('PATCH', path, { enabled: false }), name + ' is disabled.') } : { name: 'Enable', icon: 'power' as const, run: () => act(() => api('PATCH', path, { enabled: true }), name + ' is enabled.') },
    { name: 'Delete', icon: 'trash' as const, danger: true, run: async () => { if (await sure('Delete ' + name + '?', 'Whatever uses it stops working.', 'Delete', () => api('DELETE', path), 'The client was deleted.')) { go('apps', app.slug, 'clients'); refresh(); } } }];
}

function OneClient({ app, may, id, part = '', up }: { app: App; may: May; id: string; part?: string; up: [string, ...string[]][] }) {
  const path = p`applications/${app.id}/clients/${id}`, q = useData(() => get<Client>(path), id), dev = technical.use();
  if (!q.data) return <><Head title="Client" up={up} /><Wait on={q} /></>;
  const c = q.data, s = c.settings, write = may('clients.write'), hidden = s.token_endpoint_auth_method.startsWith('client_secret');
  const secret = async () => {
    const v = await ask({ title: 'Create a new client secret', text: 'The old secret keeps working for a while, so that you can change it everywhere.', submit: 'Create secret', form: [{ name: 'overlap_minutes', label: 'The old one works for', unit: 'minutes', type: 'number', value: 1440, help: 'A day has 1440. With 0 it stops at once.' }], run: v => api('POST', path + '/secret', v) });
    if (v) { await reveal('Client secret', 'Copy it now: it is not shown again.', v.client_secret); refresh(); }
  };
  const json = () => askThen({ title: 'All settings of ' + s.client_name, wide: true, text: 'Everything a client can be set to, as in the API.', form: [{ name: 'settings', label: 'Settings', type: 'json', rows: 22, value: s }], run: v => api('PATCH', path, { settings: change(s, v.settings) }, undefined, c), done: 'The settings were saved.' });
  const views: Record<string, () => ReactNode> = {
    '': () => <Connect app={app} client={c} />,
    settings: () => <Sheet key={JSON.stringify(s)} disabled={!write || !!s.document_until} text="Your changes to the client are not saved." of={clientSections(s)} run={v => api('PATCH', path, { settings: change(s, merged(s, v)) }, undefined, c)} />,
    credentials: () => <><Panel title="Client ID" note="Public. It names the client in every request."><Copyable label="Client ID" text={c.client_id} /></Panel>
      <Panel title="Client secrets" note={hidden ? 'Only a fingerprint is kept, so an existing secret cannot be shown again.' : undefined} actions={write && hidden && <Button icon="refresh" onClick={secret}>New secret</Button>}>
        {hidden ? <Table name="Secrets" rows={c.secrets} none="There is no secret." cols={[['Secret', x => <code>…{x.hint}</code>], ['Created', x => <When at={x.created_at} />], ['Expires', x => <When at={x.expires_at} />]]} /> : <p className="none">This client uses no secret. It authenticates with: {(auths[s.token_endpoint_auth_method] ?? s.token_endpoint_auth_method).toLowerCase()}.</p>}</Panel>
      <Panel title="Permissions"><Facts list={[['Can', s.grant_types.map(g => grantNames[g] ?? standard(g)).join(', ')], ['Scopes', <Scopes of={s.scopes} />], !!c.service_account_id && ['Acts as', <Named of={{ type: 'user', id: c.service_account_id }} />], ['Consent page', s.document_until ? 'Shown every time' : s.trusted ? 'Skipped' : 'Shown'], s.document_until && ['Described at', c.client_id], s.bound_tokens && ['Tokens bound by', s.bound_tokens]]} /></Panel></>,
  }, now = views[part] ? part : '';
  return <>
    <Head title={s.client_name} state={<Enabled c={c} />} lead={kindOf(s)} up={up} tabs={{ now: now || id, list: [['Connect', 'apps', app.slug, 'clients', id], ['Settings', 'apps', app.slug, 'clients', id, 'settings'], ['Credentials', 'apps', app.slug, 'clients', id, 'credentials']] }}>
      <Menu label="More actions for the client" items={[dev && write && { name: 'Edit as JSON', icon: 'terminal', run: json }, write && hidden && { name: 'New secret', icon: 'refresh', run: secret }, ...doings(app, c, may)]} /></Head>
    {!app.active_version && now === '' && <p className="warning">No policies are published, so every request about {app.name} is denied. <Link to={['apps', app.slug, 'policies']}>Write policies</Link></p>}
    {views[now]!()}<Technical of={{ 'Client ID': c.client_id, 'Service account': c.service_account_id, Settings: s }} />
  </>;
}

// ------------------------------------------------------------------ relationships and decisions

const on = (d: LoggedDecision) => refOf(d.object) ?? { type: '', id: d.object };

function Relations({ app, may, search = '' }: { app: App; may: May; search?: string }) {
  const r = refOf(search), q = useModels(), mine = q.data?.filter(x => x.app.id === app.id) ?? [], types = Object.keys(mine[0]?.model.types ?? {}).sort().map(t => app.slug + '.' + t);
  const path = p`applications/${app.id}/relations`, write = may('relations.write');
  const add = () => askThen({
    title: 'Add a relationship', submit: 'Add', wide: true, done: 'The relationship was added.', form: [{ name: 'said', label: 'Relationship', type: 'own', parts: true, view: (c: Common) => <Relationship {...c} all={mine} /> }, { name: 'expires_at', label: 'Ends on (optional)', type: 'when' }],
    run: v => api('POST', path, { add: [{ ...v.said, expires_at: v.expires_at }] }),
  });
  const away = (l: Tuple[]) => sureThen(l.length === 1 ? 'Remove this relationship?' : 'Remove ' + l.length + ' relationships?', l.length === 1 ? <><Said of={l[0]!} />. This ends at once.</> : 'The access they give ends at once.', 'Remove', () => api('POST', path, { remove: l }), many(l.length, 'relationship was', 'relationships were') + ' removed.');
  const button = write && types.length > 0 && <Button tone="primary" icon="plus" onClick={add}>Add relationship</Button>;
  return <Panel title="Relationships" note="Who is what to which object, such as “Ana is editor of Budget”. Your application normally keeps these up to date through the API." actions={button}>
    {q.data && !types.length ? <Empty icon="explorer" title="No model is active" action={<Go to={['apps', app.slug, 'policies']}>Write policies</Go>}>Relationships need a published model that says which kinds of objects there are.</Empty> : <>
      {types.length > 0 && <Around key={search} types={types} given={r} show={(t, id) => go('apps', app.slug, 'relations', ...(id ? [t + ':' + id] : []))} />}
      <Pages<Tuple> path={path} query={r && { object_type: r.type, object_id: r.id }} name="Relationships" none={<Empty icon="explorer" title={r ? 'Nothing is related to it' : 'No relationships yet'} action={button}>{!r && 'They appear once your application writes them, or you add one.'}</Empty>} bulk={[write && { name: 'Remove', danger: true, run: away }]} cols={[['Relationship', t => <Said of={t} />], ['Expires', t => <When at={t.expires_at} />], ['Added by', t => <Source of={t.source} />]]}
        menu={t => [{ name: 'Show as a graph', icon: 'explorer', to: at('explorer', 'graph', t.object.type, t.object.id) }, write && { name: 'Remove', icon: 'trash', danger: true, run: () => away([t]) }]} /></>}
  </Panel>;
}
/** Only what is around one thing. */
function Around({ types, given, show }: { types: string[]; given?: { type: string; id: string }; show: (type: string, id?: string) => void }) {
  const [type, set] = useState(given && types.includes(given.type) ? given.type : types[0]!);
  return <div className="toolbar"><select aria-label="Type of object" value={type} onChange={ev => set(ev.target.value)}>{types.map(t => <option key={t} value={t}>{plain(kindWord(t))}</option>)}</select>
    <div className="filter"><Select key={type} id="which" name="" label={'Which ' + kindWord(type)} from={objects(type, true)} placeholder={'Any ' + kindWord(type)} value={given?.type === type ? given.id : undefined} change={id => (id || given) && show(type, id)} /></div></div>;
}

function Decisions({ app, result = '' }: { app: App; result?: string }) {
  const show = (d: LoggedDecision) => inspect(plain(d.action), <><Facts list={[['Result', <State of={d.result} />], ['Reason', reasonOf(d.reason)], ['Time', <When at={d.at} />], ['Person or service', <Named of={{ type: 'user', id: d.principal }} />], ['Object', <Thing of={on(d)} />], !!d.policy_version && ['Policies', 'Version ' + d.policy_version]]} />
    <p className="below-it"><Go to={['explorer', 'check', d.principal, on(d).type, on(d).id, d.action]} icon="explorer">Check it again now</Go></p>{!!d.request && <><h3>The request</h3><Json of={d.request} /></>}</>);
  return <Panel title="Decisions" note="What was asked and answered. Denied requests are always recorded; the organization’s settings say whether allowed ones and their details are too.">
    <div className="toolbar"><Segments label="Result" now={result} list={[['', 'All'], ['allow', 'Allowed'], ['deny', 'Denied'], ['indeterminate', 'No decision']].map(([k, name]) => [k!, name!, at('apps', app.slug, 'decisions', ...(k ? [k] : []))])} /></div>
    <Pages<LoggedDecision> path={p`applications/${app.id}/decisions`} query={{ result }} name="Decisions" none={<Empty icon="explorer" title="No decisions recorded">{result ? 'None has this result.' : 'They appear once ' + app.name + ' asks for access decisions.'}</Empty>} cols={[['Person or service', d => <span className="name"><Named of={{ type: 'user', id: d.principal }} /></span>], ['Request', d => <>{plain(d.action)} <Thing of={on(d)} /><ID of={d.action} /></>],
      ['Result', d => <Lead note={reasonOf(d.reason)}><State of={d.result} /></Lead>], ['Time', d => <When at={d.at} />], ['', d => <Button tone="quiet" onClick={() => { show(d); }}>Details</Button>]]} />
  </Panel>;
}
