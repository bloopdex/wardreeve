// Applications: registering them, their clients, relationships, and what was decided about them.
import type { ReactNode } from 'react';
import { api, can, canAll, change, get, go, p, readNode, refresh, tuple, useData, words, wrong, type Paged } from './lib';
import type { App, Client, LoggedDecision, NewClient, Settings, Tuple } from './types';
import { Connect } from './developers';
import { Studio, Versions } from './studio';
import { Button, Facts, Head, Json, Link, More, Pages, Panel, Row, Search, State, Table, Tabs, Tag, Tags, Wait, When, act, ask, askThen, reveal, sure, sureThen, type Field } from './ui';

export type May = (x: string) => boolean;

export function Applications([slug, part = 'clients', id]: string[]) {
  return slug ? <OneApplication slug={slug} part={part} id={id} /> : <List />;
}

const settingsForm = (a?: App): Field[] => [
  { name: 'name', label: 'Name', value: a?.name, required: true, max: 100 }, { name: 'audience', label: 'Audience', value: a?.audience, help: 'What access tokens for this application name, usually the address of its API. Empty: made from the short name.' },
  { name: 'require_assignment', label: 'Only people with a role in it may sign in', type: 'check', value: a?.settings.require_assignment }, { name: 'four_eyes', label: 'Someone else must approve policies before they are published', type: 'check', value: a?.settings.four_eyes },
  { name: 'min_aal', label: 'Signing in needs', type: 'select', value: a?.settings.min_aal ?? 0, options: [{ value: 0, label: 'what the organization demands' }, { value: 2, label: 'always a second factor' }] }];
const pack = ({ name, slug, audience, ...s }: Record<string, any>) => ({ name, ...(slug && { slug }), ...(audience && { audience }), settings: { ...s, min_aal: Number(s.min_aal) } });

function List() {
  const add = async () => {
    const a = await ask<App>({
      title: 'New application', submit: 'Create', run: v => api('POST', 'applications', pack(v)),
      form: [{ name: 'slug', label: 'Short name', required: true, help: 'Lower-case letters, digits and -. It is part of type names, such as docs.document, and cannot be changed.' }, ...settingsForm()],
    });
    if (a) go('apps', a.slug);
  };
  const button = canAll('tenant:applications.write') && <Button tone="primary" onClick={add}>New application</Button>, q = useData(() => get<Paged<App>>('applications'));
  return <>
    <Head title="Applications" lead="What people sign in to, and what asks for decisions. Each has clients that connect it, and policies of its own.">{button}</Head>
    {!q.data ? <Wait on={q} /> : <Table name="Applications" rows={q.data.items} text={a => a.name + ' ' + a.slug} none={canAll('tenant:applications.write') ? 'Register your first application: give it a name, add a client, and copy the settings into your code. That takes a few minutes.' : 'There are no applications you may see.'} cols={[
      ['Name', a => <Link to={['apps', a.slug]}>{a.name}</Link>], ['Short name', a => <code>{a.slug}</code>], ['Audience', a => <code>{a.audience}</code>], ['Policies', a => a.active_version ? <Tag tone="good">{'version ' + a.active_version}</Tag> : <Tag tone="warn">none yet</Tag>], ['Created', a => <When at={a.created_at} />]]} />}
  </>;
}

function OneApplication({ slug, part, id }: { slug: string; part: string; id?: string }) {
  const q = useData(() => get<App>(p`applications/${slug}`), slug);
  if (!q.data) return <><Head title="Application" up={['Applications', 'apps']} /><Wait on={q} /></>;
  const app = q.data, may: May = x => can('application:' + x, 'application:' + app.id);
  const remove = async () => { if (await sure('Delete ' + app.name + '?', 'Its clients, policies and relationships are erased. Applications that sign in through it stop working.', 'Delete', () => api('DELETE', p`applications/${app.id}`))) go('apps'); };
  let view: ReactNode;
  switch (part) {
    case 'policies': view = id ? <Studio key={id} app={app} may={may} id={id} /> : <Versions app={app} may={may} />; break;
    case 'relations': view = <Relations app={app} may={may} search={id} />; break;
    case 'decisions': view = <Decisions app={app} result={id} />; break;
    default: view = id ? <OneClient key={id} app={app} may={may} id={id} /> : <Clients app={app} may={may} />;
  }
  return <>
    <Head title={app.name} up={['Applications', 'apps']} lead={<><code>{app.slug}</code> · audience <code>{app.audience}</code></>}>
      {may('write') && <Button onClick={() => askThen({ title: 'Settings of ' + app.name, form: settingsForm(app), run: v => api('PATCH', p`applications/${app.id}`, pack(v)) })}>Settings</Button>}
      {canAll('tenant:applications.write') && <Button tone="danger" onClick={remove}>Delete</Button>}</Head>
    <Tabs now={part} list={[['Clients', 'apps', slug, 'clients'], ['Policies', 'apps', slug, 'policies'], may('relations.read') && ['Relationships', 'apps', slug, 'relations'], may('decisions.explain') && ['Decisions', 'apps', slug, 'decisions']]} />
    {view}
  </>;
}

// ------------------------------------------------------------------ clients

const device = 'urn:ietf:params:oauth:grant-type:device_code', exchange = 'urn:ietf:params:oauth:grant-type:token-exchange';
const presets: Record<string, { label: string; auth: string; grants: string[]; scopes: string[] }> = {
  web: { label: 'Website with a server: signs people in and asks for decisions', auth: 'client_secret_basic', grants: ['authorization_code', 'refresh_token', 'client_credentials'], scopes: ['openid', 'profile', 'email', 'offline_access', 'authz.check', 'authz.write'] },
  spa: { label: 'Browser or mobile app without a server', auth: 'none', grants: ['authorization_code', 'refresh_token'], scopes: ['openid', 'profile', 'email', 'offline_access'] },
  device: { label: 'Television or command line', auth: 'none', grants: [device, 'refresh_token'], scopes: ['openid', 'profile', 'offline_access'] },
  service: { label: 'Program that acts for itself', auth: 'client_secret_basic', grants: ['client_credentials'], scopes: ['authz.check', 'authz.write'] },
  agent: { label: 'Agent that decides beside the application', auth: 'client_secret_basic', grants: ['client_credentials'], scopes: ['authz.check', 'authz.sync'] },
};
const grantNames = [{ value: 'authorization_code', label: 'authorization_code: people sign in' }, { value: 'refresh_token', label: 'refresh_token: stay signed in' }, { value: 'client_credentials', label: 'client_credentials: act for itself' },
  { value: device, label: 'device_code: sign in on another device' }, { value: exchange, label: 'token-exchange: act on somebody’s behalf' }];
const auths = ['none', 'client_secret_basic', 'client_secret_post', 'private_key_jwt', 'tls_client_auth', 'self_signed_tls_client_auth'];
const short = (g: string) => g.replace('urn:ietf:params:oauth:grant-type:', '');
const Enabled = ({ c }: { c: Client }) => c.enabled ? <Tag tone="good">on</Tag> : <Tag tone="bad">off</Tag>;

export async function newClient(app: App) {
  const c = await ask<NewClient>({
    title: 'New client', submit: 'Create', form: [{ name: 'client_name', label: 'Name', required: true, max: 100, help: 'People see it when they are asked for consent.' }, { name: 'preset', label: 'Kind', type: 'select', options: Object.entries(presets).map(([value, x]) => ({ value, label: x.label })) },
      { name: 'redirect_uris', label: 'Addresses to return to after signing in', type: 'lines', help: 'Exact addresses, one per line, such as http://localhost:8081/callback while you develop.' }, { name: 'trusted', label: 'It is our own: do not ask people for consent', type: 'check' }],
    run: v => {
      const x = presets[v.preset]!;
      return api('POST', p`applications/${app.id}/clients`, { client_name: v.client_name, redirect_uris: v.redirect_uris, token_endpoint_auth_method: x.auth, grant_types: x.grants, scopes: x.scopes, trusted: v.trusted });
    },
  });
  if (c?.client_secret) await reveal('The client secret', 'Copy it now. It is not shown again. The client ID is ' + c.client_id + '.', c.client_secret);
  if (c) go('apps', app.slug, 'clients', c.client_id);
}

function Clients({ app, may }: { app: App; may: May }) {
  const q = useData(() => get<Paged<Client>>(p`applications/${app.id}/clients`), app.id);
  if (!q.data) return <Wait on={q} />;
  const write = may('clients.write'), list = q.data.items;
  return <>
    {!app.active_version && list.length > 0 && <p className="warning">No policies are active, so every question about {app.name} is refused. <Link to={['apps', app.slug, 'policies']}>Write them</Link></p>}
    <Panel title="Clients" note="A client is what signs people in or asks for decisions for this application: one for the website, one for the mobile app, one for a job." actions={write && <Button tone="primary" onClick={() => newClient(app)}>New client</Button>}>
      <Table name="Clients" rows={list} none={<>No clients yet. The first connects {app.name} to Wardreeve.</>} cols={[['Name', c => <Link to={['apps', app.slug, 'clients', c.client_id]}>{c.settings.client_name}</Link>], ['Client ID', c => <code>{c.client_id}</code>],
        ['Proves itself with', c => c.settings.token_endpoint_auth_method], ['Grants', c => <Tags of={c.settings.grant_types.map(short)} />], ['State', c => <Enabled c={c} />]]} />
    </Panel>
  </>;
}

/** The settings most clients need. Empty means the default, so empty ones are left out. */
const clientForm = (s: Settings): Field[] => [
  { name: 'client_name', label: 'Name', value: s.client_name, required: true, max: 100 }, { name: 'redirect_uris', label: 'Addresses to return to after signing in', type: 'lines', value: s.redirect_uris, help: 'Exact addresses, one per line.' },
  { name: 'post_logout_redirect_uris', label: 'Addresses to return to after signing out', type: 'lines', value: s.post_logout_redirect_uris, rows: 2 }, { name: 'backchannel_logout_uri', label: 'Address to tell when a session ends', type: 'url', value: s.backchannel_logout_uri, help: 'Called by the server (back-channel logout).' },
  { name: 'client_uri', label: 'Its home page', type: 'url', value: s.client_uri, help: 'The account page leads back there.' }, { name: 'initiate_login_uri', label: 'Its address that begins a sign-in', type: 'url', value: s.initiate_login_uri, help: 'People go on there after they registered or recovered their account.' },
  { name: 'grant_types', label: 'Grants', type: 'checks', value: s.grant_types, options: grantNames }, { name: 'scopes', label: 'Scopes it may ask for', type: 'lines', value: s.scopes, rows: 4 },
  { name: 'token_endpoint_auth_method', label: 'Proves itself with', type: 'select', value: s.token_endpoint_auth_method, options: auths }, { name: 'min_aal', label: 'Signing in needs', type: 'select', value: s.min_aal ?? 0, options: [{ value: 0, label: 'what the application demands' }, { value: 2, label: 'always a second factor' }] },
  { name: 'access_token_minutes', label: 'Minutes an access token is good for', type: 'number', value: s.access_token_minutes, help: 'Empty means the default.' }, { name: 'refresh_max_days', label: 'Days people stay signed in at most', type: 'number', value: s.refresh_max_days, help: 'Empty means the default.' },
  { name: 'trusted', label: 'It is our own: do not ask people for consent', type: 'check', value: s.trusted }, { name: 'roles_in_tokens', label: 'Name the person’s roles in access tokens', type: 'check', value: s.roles_in_tokens },
  { name: 'opaque_tokens', label: 'Access tokens that only this server can read', type: 'check', value: s.opaque_tokens }, { name: 'require_pushed_authorization_requests', label: 'Requests must be pushed first (PAR)', type: 'check', value: s.require_pushed_authorization_requests }];
function merged(s: Settings, v: Record<string, any>) {
  const now: Record<string, any> = { ...s, ...v, min_aal: Number(v.min_aal) };
  for (const k in v) if (!now[k] || Array.isArray(now[k]) && !now[k].length) delete now[k];
  return now;
}

function OneClient({ app, may, id }: { app: App; may: May; id: string }) {
  const path = p`applications/${app.id}/clients/${id}`, q = useData(() => get<Client>(path), id);
  if (!q.data) return <Wait on={q} />;
  const c = q.data, s = c.settings, write = may('clients.write'), uris = (l: string[]) => l.map(u => <div key={u}><code>{u}</code></div>);
  const secret = async () => {
    const v = await ask({ title: 'New client secret', text: 'The old secret keeps working for a while, so that you can change it everywhere.', submit: 'Make a new secret', form: [{ name: 'overlap_minutes', label: 'Minutes the old one still works', type: 'number', value: 1440 }], run: v => api('POST', path + '/secret', v) });
    if (v) { await reveal('The client secret', 'Copy it now. It is not shown again.', v.client_secret); refresh(); }
  };
  const remove = async () => { if (await sure('Delete this client?', 'Whatever uses it stops working.', 'Delete', () => api('DELETE', path))) go('apps', app.slug); };
  return <>
    <Panel title={<>{s.client_name} <Enabled c={c} /></>} actions={write && <>
      <Button onClick={() => askThen({ title: 'Settings of ' + s.client_name, wide: true, form: clientForm(s), run: v => api('PATCH', path, { settings: change(s, merged(s, v)) }) })}>Edit</Button>
      <Button onClick={() => askThen({ title: 'All settings of ' + s.client_name, wide: true, text: 'Everything a client can be set to, as in the API.', form: [{ name: 'settings', label: 'Settings', type: 'json', rows: 22, value: s }], run: v => api('PATCH', path, { settings: change(s, v.settings) }) })}>Edit as JSON</Button>
      {s.token_endpoint_auth_method.startsWith('client_secret') && <Button onClick={secret}>New secret</Button>}
      <Button onClick={() => c.enabled ? sureThen('Switch this client off?', 'Its tokens stop working at once.', 'Switch off', () => api('PATCH', path, { enabled: false })) : act(() => api('PATCH', path, { enabled: true }))}>{c.enabled ? 'Switch off' : 'Switch on'}</Button>
      <Button tone="danger" onClick={remove}>Delete</Button></>}>
      <Facts list={[['Client ID', <code>{c.client_id}</code>], c.service_account_id && ['Service account', <Link to={['users', c.service_account_id]}>{c.service_account_id}</Link>], ['Proves itself with', s.token_endpoint_auth_method], ['Grants', <Tags of={s.grant_types.map(short)} />], ['Scopes', <Tags of={s.scopes} />],
        s.redirect_uris && ['Returns to', uris(s.redirect_uris)], s.post_logout_redirect_uris && ['After signing out', uris(s.post_logout_redirect_uris)], ['Consent page', s.trusted ? 'never' : 'yes'], (s.min_aal ?? 0) > 1 && ['Second factor', 'always'], s.bound_tokens && ['Tokens bound by', s.bound_tokens],
        ['Secrets', c.secrets.length ? c.secrets.map((x, i) => <div key={i}>…{x.hint} since <When at={x.created_at} />{x.expires_at && <> until <When at={x.expires_at} /></>}</div>) : 'none']]} />
    </Panel>
    <Connect app={app} client={c} />
  </>;
}

// ------------------------------------------------------------------ relationships and decisions

function Relations({ app, may, search = '' }: { app: App; may: May; search?: string }) {
  const [type, ...rest] = search.split(':'), query = search ? { object_type: type, object_id: rest.join(':') } : {};
  const path = p`applications/${app.id}/relations`;
  const add = () => askThen({
    title: 'New relationship', submit: 'Add', form: [{ name: 'object_type', label: 'Type of object', required: true, value: app.slug + '.' }, { name: 'object_id', label: 'Its ID', required: true }, { name: 'relation', label: 'Relation', required: true }, { name: 'user', label: 'Person', type: 'user' },
      { name: 'group', label: 'or members of a group', type: 'group' }, { name: 'subject', label: 'or another subject, as type:id#relation', placeholder: 'docs.folder:7' }, { name: 'expires_at', label: 'Until (optional)', type: 'when' }],
    run: v => {
      if ([v.user, v.group, v.subject].filter(Boolean).length !== 1) throw wrong('Name exactly one subject.');
      const subject = v.user ? { type: 'user', id: v.user } : v.group ? { type: 'group', id: v.group, relation: 'member' } : readNode(v.subject);
      return api('POST', path, { add: [{ object: { type: v.object_type, id: v.object_id }, relation: v.relation, subject, expires_at: v.expires_at }] });
    },
  });
  return <Panel title="Relationships" note={<>Who has what relation to which object, as the application or a person has written it. Your application normally keeps these up to date through the API.</>} actions={may('relations.write') && <Button tone="primary" onClick={add}>New relationship</Button>}>
    <Search label={'Object, such as ' + app.slug + '.document:7'} value={search} to={['apps', app.slug, 'relations']} />
    <Pages<Tuple> path={path} query={query} name="Relationships" none="There are no relationships." cols={[['Relationship', t => <code>{tuple(t)}</code>], ['Until', t => <When at={t.expires_at} none="always" />], ['From', t => t.source || 'by hand'],
      ['', t => <Row><Link to={['explorer', 'graph', t.object.type, t.object.id]}>Graph</Link>{may('relations.write') && <Button tone="danger" onClick={() => act(() => api('POST', path, { remove: [t] }))}>Remove</Button>}</Row>]]} />
  </Panel>;
}

function Decisions({ app, result = '' }: { app: App; result?: string }) {
  return <Panel title="Decisions" note="What was asked and answered. Refusals are always kept; permits, and the questions themselves, if the organization’s settings say so.">
    <Row>{[['', 'All'], ['allow', 'Allowed'], ['deny', 'Refused'], ['indeterminate', 'Could not tell']].map(([k, name]) => <a key={k} className="button small-button" aria-current={result === k ? 'true' : undefined} href={'#apps/' + app.slug + '/decisions' + (k && '/' + k)}>{name}</a>)}</Row>
    <Pages<LoggedDecision> path={p`applications/${app.id}/decisions`} query={{ result }} name="Decisions" none="Nothing was logged." cols={[['When', d => <When at={d.at} />], ['Who', d => <Link to={['users', d.principal]}>{d.principal}</Link>], ['Wanted to', d => <code>{d.action}</code>], ['On', d => <code>{d.object}</code>],
      ['Answer', d => <State of={d.result} />], ['Why', d => words(d.reason)], ['Version', d => d.policy_version], ['Question', d => d.request && <More label="Show"><Json of={d.request} /></More>]]} />
  </Panel>;
}
