// The organization's settings, how people sign in, identity providers, webhooks, keys, audit log, and tenants.
import { useState } from 'react';
import { api, at, canAll, change, download, get, me, p, refresh, useData, type Paged } from './lib';
import type { Checkpoint, ConnectionInfo, Delivery, Domain, Info, Report, Tenant, Limits, TenantSettings, Webhook } from './types';
import { Events } from './account';
import { Button, Copyable, Fields, Head, Json, Link, Load, Panel, Row, State, Table, Tag, Tags, Wait, When, act, ask, askThen, attempt, read, reveal, sureThen, toast, type Field } from './ui';

// ------------------------------------------------------------------ settings of the tenant

type Section = { title: string; note?: string; fields: Field[] };
const sections = {
  organization: (s: TenantSettings): Section[] => [
    { title: 'Appearance', note: 'What people see on the sign-in pages. A button’s text turns black or white by itself, so that it can be read.', fields: [
      { name: 'branding.color', label: 'Color of buttons', placeholder: '#0b5a77', value: s.branding?.color }, { name: 'branding.support', label: 'Whom to ask for help', help: 'Shown on the sign-in pages.', max: 200, value: s.branding?.support }] },
    { title: 'Policies and records', fields: [
      { name: 'timezone', label: 'Time zone for policies', placeholder: 'Europe/Berlin', help: 'For rules about hours and weekdays. Empty means UTC.', value: s.timezone },
      { name: 'decisions.log_permits', label: 'Log permits too, not only refusals', type: 'check', value: s.decisions?.log_permits }, { name: 'decisions.log_inputs', label: 'Keep the questions, so that new policies can be tried on them', type: 'check', help: 'Questions can contain personal data.', value: s.decisions?.log_inputs },
      { name: 'decisions.retention_days', label: 'Days to keep decisions', type: 'number', help: '0 means the default.', value: s.decisions?.retention_days }, { name: 'governance.stale_days', label: 'Access counts as unused after so many days', type: 'number', help: '0 means 90.', value: s.governance?.stale_days }] },
  ],
  authentication: (s: TenantSettings): Section[] => [
    { title: 'Signing in', note: 'Passkeys always work, and count as two factors.', fields: [
      { name: 'login.mfa', label: 'Second factor', type: 'select', value: s.login?.mfa, options: [{ value: '', label: 'for everyone who administers something' }, { value: 'all', label: 'for everybody' }, { value: 'optional', label: 'only for those who set one up' }] },
      { name: 'login.risk', label: 'When a sign-in looks unusual', type: 'select', value: s.login?.risk, options: [{ value: '', label: 'record it' }, { value: 'step_up', label: 'ask for more proof' }, { value: 'block', label: 'ask for more proof, and refuse the most unusual' }] },
      { name: 'login.no_password', label: 'No passwords: people sign in with passkeys or through a provider', type: 'check', value: s.login?.no_password }, { name: 'login.email_code', label: 'People can sign in with a code sent by email', type: 'check', value: s.login?.email_code },
      { name: 'login.sms_code', label: 'Codes by text message as a second factor, for those who have no other', type: 'check', help: 'Text messages can be intercepted. Prefer passkeys and authenticator apps.', value: s.login?.sms_code }, { name: 'login.sign_up', label: 'Anybody can create an account', type: 'check', value: s.login?.sign_up }] },
    { title: 'Passwords', note: 'New passwords are also checked against a list of common ones, and against the name and address of the person.', fields: [
      { name: 'password.min_length', label: 'Shortest length', type: 'number', help: '0 means 15, or 8 for people with a second factor.', value: s.password?.min_length }, { name: 'password.max_age_days', label: 'Must be changed after so many days', type: 'number', help: '0 means never, which is what NIST SP 800-63B recommends.', value: s.password?.max_age_days },
      { name: 'password.blocked', label: 'Words that passwords must not contain', type: 'lines', value: s.password?.blocked }] },
    { title: 'Sessions', note: 'Applications can demand a second factor or a fresh sign-in on top: in their settings, in a client, or by a policy.', fields: [
      { name: 'session.idle_minutes', label: 'End after so many minutes without use', type: 'number', help: '0 means the default.', value: s.session?.idle_minutes }, { name: 'session.max_hours', label: 'End after so many hours in any case', type: 'number', help: '0 means the default.', value: s.session?.max_hours },
      { name: 'session.max_concurrent', label: 'Sessions one person may have at a time', type: 'number', help: '0 means any number; otherwise the oldest ends.', value: s.session?.max_concurrent }] },
  ],
};

function SettingsForm({ of, name }: { of: Section[]; name?: string }) {
  const write = canAll('tenant:settings.write'), all = of.flatMap(x => x.fields), [waiting, wait] = useState(false);
  const own: Field[] = name === undefined ? [] : [{ name: 'name', label: 'Name of the organization', value: name, required: true, max: 200 }];
  return <form onSubmit={async ev => {
    ev.preventDefault();
    const root = ev.currentTarget;
    wait(true);
    await attempt(async () => {
      const settings: Record<string, any> = {};
      for (const [k, v] of Object.entries(await read(root, all))) {
        const [a, b] = k.split('.') as [string, string?];
        if (b) (settings[a] ??= {})[b] = v; else settings[a] = v;
      }
      await api('PATCH', 'tenant', { ...await read(root, own), settings });
      refresh();
    }, 'The settings are saved.');
    wait(false);
  }}><fieldset className="plain" disabled={!write}>
    {own.length > 0 && <Panel title="General"><Fields list={own} /></Panel>}
    {of.map(x => <Panel key={x.title} title={x.title} note={x.note}><div className="cols"><Fields list={x.fields} /></div></Panel>)}
    {write && <p><button className="primary" disabled={waiting}>Save</button></p>}</fieldset></form>;
}

export function Organization() {
  const q = useData(() => Promise.all([get<Tenant>('tenant'), get<Paged<Domain>>('domains')]));
  if (!q.data) return <><Head title="Organization" /><Wait on={q} /></>;
  const [t, domains] = q.data, write = canAll('tenant:settings.write');
  const add = () => askThen({ title: 'Add a host name', form: [{ name: 'host', label: 'Host name', required: true, placeholder: 'login.example.com' }], submit: 'Add', run: v => api('POST', 'domains', v) });
  return <>
    <Head title="Organization" lead="A tenant of its own: its people, applications, policies and keys are seen by nobody outside it, administrators of the server’s platform tenant included." />
    <SettingsForm key={JSON.stringify(t)} name={t.name} of={sections.organization(t.settings as TenantSettings)} />
    <Logo hash={(t.settings as TenantSettings).branding?.logo} />
    <Panel title="Host names" note="People can reach this organization under your own host name. Passkeys belong to the host name where they were made." actions={write && <Button onClick={add}>Add a host name</Button>}>
      <Table name="Host names" rows={domains.items} none="Only the address of this server." cols={[['Host', d => <code>{d.host}</code>],
        ['State', d => d.verified_at ? <Tag tone="good">verified</Tag> : <><Tag tone="warn">waiting</Tag><p className="small">Publish this TXT record, then verify: <code>_wardreeve-challenge.{d.host}</code> <code>{d.token}</code></p></>],
        ['', d => write && <Row>{!d.verified_at && <Button onClick={() => act(() => api('POST', p`domains/${d.host}/verify`), 'The host name is verified.')}>Verify</Button>}
          <Button tone="danger" onClick={() => sureThen('Remove ' + d.host + '?', 'Passkeys that were made there stop working.', 'Remove', () => api('DELETE', p`domains/${d.host}`))}>Remove</Button></Row>]]} /></Panel>
    {canAll('tenant:export') && <Panel title="Export" note="Everything about the organization except secrets, as one JSON object per line."><Button onClick={() => attempt(() => download('export', me().tenant.slug + '.jsonl'), 'The export was saved.')}>Export</Button></Panel>}
  </>;
}

function Logo({ hash }: { hash?: string }) {
  const write = canAll('tenant:settings.write');
  const upload = async (file: File | undefined) => {
    if (!file) return;
    if (file.size > 256 * 1024) { toast('The picture is larger than 256 KiB.', true); return; }
    const address = await new Promise<string>((done, fail) => { const r = new FileReader(); r.onload = () => done(r.result as string); r.onerror = () => fail(r.error); r.readAsDataURL(file); });
    act(() => api('PUT', 'tenant/logo', { image: address.slice(address.indexOf(',') + 1) }), 'The logo is on the sign-in pages.');
  };
  return <Panel title="Logo" note="On the sign-in pages, 40 pixels high. A PNG or JPEG picture of at most 256 KiB. It is stored here, so no other server sees who signs in.">
    {hash ? <p><img src={me().tenant.base + '/logo/' + hash} alt="The logo" height={40} /></p> : <p>There is none; the pages show the organization’s name.</p>}
    {write && <Row><label className="file">{hash ? 'Replace it' : 'Upload a picture'} <input type="file" accept="image/png,image/jpeg" onChange={ev => { upload(ev.currentTarget.files?.[0]); ev.currentTarget.value = ''; }} /></label>
      {hash && <Button tone="danger" onClick={() => act(() => api('DELETE', 'tenant/logo'), 'The logo was removed.')}>Remove</Button>}</Row>}</Panel>;
}

export const Authentication = () => <>
  <Head title="Signing in" lead="How people prove who they are, and how long that lasts."><Link to={['connections']}>Identity providers</Link></Head>
  <Load of={() => get<Tenant>('tenant')}>{t => <SettingsForm key={JSON.stringify(t)} of={sections.authentication(t.settings as TenantSettings)} />}</Load></>;

// ------------------------------------------------------------------ identity providers

const guides: Record<string, { label: string; settings: object }> = {
  oidc: { label: 'OpenID Connect: Entra ID, Okta, Google, Keycloak …', settings: { issuer: 'https://login.microsoftonline.com/TENANT-ID/v2.0', client_id: '', scopes: ['openid', 'profile', 'email'], domains: ['example.com'] } },
  github: { label: 'GitHub', settings: { client_id: '' } },
  ldap: { label: 'LDAP or Active Directory', settings: { domains: ['example.com'], ldap: { url: 'ldaps://dc.example.com', bind_dn: 'cn=wardreeve,ou=services,dc=example,dc=com', base_dn: 'dc=example,dc=com', filter: '(sAMAccountName={login})', id: 'objectGUID', username: 'sAMAccountName', nested: true } } },
};

export function Connections() {
  const write = canAll('tenant:connections.write');
  const edit = (kind: string, c?: ConnectionInfo) => askThen({
    title: c ? 'Edit ' + c.name : 'New identity provider', wide: true, form: [!c && { name: 'slug', label: 'Short name', required: true, help: 'Part of the address the provider returns to; it cannot be changed.' }, { name: 'name', label: 'Name on the button', value: c?.name, required: true, max: 100 },
      { name: 'settings', label: 'Settings', type: 'json', rows: 14, value: c?.settings ?? guides[kind]!.settings }, { name: 'secret', label: kind === 'ldap' ? 'Password of the account for searching' : 'Client secret', type: 'password', autocomplete: 'new-password', help: c?.has_secret && 'Empty keeps the present one.' },
      { name: 'enabled', label: 'People can use it', type: 'check', value: c?.enabled ?? true }],
    run: v => {
      if (!v.secret) delete v.secret;
      return c ? api('PATCH', p`connections/${c.id}`, { ...v, settings: change(c.settings, v.settings) }) : api('POST', 'connections', { ...v, kind });
    },
  });
  const add = async () => { const v = await ask({ title: 'New identity provider', submit: 'Next', form: [{ name: 'kind', label: 'Kind', type: 'select', options: Object.entries(guides).map(([value, g]) => ({ value, label: g.label })) }], run: v => v }); if (v) await edit(v.kind); };
  const test = async (c: ConnectionInfo) => {
    const r = await ask({ title: 'Look someone up', text: 'This shows what the directory says about a person, without a password.', submit: 'Look up', form: [{ name: 'login', label: 'Username or email', required: true }], run: v => api('POST', p`connections/${c.id}/test`, v) });
    if (r) await ask({ title: r.username || r.subject, submit: 'Close', body: <Json of={r} /> });
  };
  return <>
    <Head title="Identity providers" lead="People can sign in with accounts they have elsewhere. An existing account is joined by its email address only if the provider has confirmed the address, speaks for its domain, and the account administers nothing.">{write && <Button tone="primary" onClick={add}>Add a provider</Button>}</Head>
    <Load of={() => get<Paged<ConnectionInfo>>('connections')}>{q => <Table name="Identity providers" rows={q.items} none="There are none. People sign in with accounts of this organization." cols={[['Name', c => <><strong>{c.name}</strong> {c.enabled ? <Tag tone="good">on</Tag> : <Tag>off</Tag>}</>], ['Kind', c => c.kind], ['For', c => <Tags of={c.settings.domains} />], ['Returns to', c => c.callback_url && <code>{c.callback_url}</code>],
      ['', c => write && <Row><Button onClick={() => edit(c.kind, c)}>Edit</Button>{c.kind === 'ldap' && <Button onClick={() => test(c)}>Test</Button>}
        <Button tone="danger" onClick={() => sureThen('Remove ' + c.name + '?', 'People can no longer sign in through it. Their accounts stay.', 'Remove', () => api('DELETE', p`connections/${c.id}`))}>Remove</Button></Row>]]} />}</Load>
  </>;
}

// ------------------------------------------------------------------ webhooks and keys

export function Webhooks() {
  const q = useData(() => Promise.all([get<Paged<Webhook>>('webhooks'), get<Paged<Delivery>>('deliveries')]));
  const form = (w?: Webhook): Field[] => [{ name: 'url', label: 'Address', value: w?.url, required: true, placeholder: 'https://example.com/hooks' }, { name: 'events', label: 'Events', type: 'lines', value: w?.events ?? ['*'], help: 'Beginnings of event names, one per line, such as user. or role. – or * for all.' }, { name: 'enabled', label: 'On', type: 'check', value: w?.enabled ?? true }];
  const add = async () => { const w = await ask<Webhook>({ title: 'New webhook', form: form(), submit: 'Create', run: v => api('POST', 'webhooks', v) }); if (w) { await reveal('The signing secret', 'Your receiver needs it to check where messages come from. It is not shown again.', w.secret!); refresh(); } };
  const top = <Head title="Webhooks" lead="Your servers are told when something happens here."><Link to={['developers', 'webhooks']}>How to receive them</Link><Button tone="primary" onClick={add}>New webhook</Button></Head>;
  if (!q.data) return <>{top}<Wait on={q} /></>;
  return <>{top}
    <Table name="Webhooks" rows={q.data[0].items} none="There are none." cols={[['Address', w => <code>{w.url}</code>], ['Events', w => <Tags of={w.events} />], ['State', w => !w.enabled ? <Tag>off</Tag> : w.failing ? <Tag tone="bad">{w.failing + ' waiting after failures'}</Tag> : <Tag tone="good">on</Tag>],
      ['', w => <Row><Button onClick={() => askThen({ title: 'Edit webhook', form: form(w), run: v => api('PUT', p`webhooks/${w.id}`, v) })}>Edit</Button><Button tone="danger" onClick={() => sureThen('Remove this webhook?', 'Messages that were not delivered yet are dropped.', 'Remove', () => api('DELETE', p`webhooks/${w.id}`))}>Remove</Button></Row>]]} />
    <Panel title="Not delivered" note="Webhooks, mail and text messages that are still to be sent, and those that were given up in the last days.">
      <Table name="Deliveries" rows={q.data[1].items} none="Everything has arrived." cols={[['Since', d => <When at={d.created_at} />], ['Kind', d => d.kind], ['To', d => d.target], ['Attempts', d => d.attempts], ['Last problem', d => d.error], ['Next', d => d.given_up ? <Tag tone="bad">given up</Tag> : <When at={d.next_at} />]]} /></Panel>
  </>;
}

export function Keys() {
  const q = useData(() => get<Paged<Info>>('keys')), write = canAll('tenant:keys.write'), items = q.data?.items ?? [];
  const rotate = (alg: string) => sureThen('Switch to the next ' + alg + ' key?', 'New tokens are signed with it. The old key still verifies until the last token it signed has expired.', 'Rotate', () => api('POST', 'keys/rotate', { alg }));
  return <>
    <Head title="Signing keys" lead="Keys are rotated by themselves. The next key is published long before it is used, so that applications know it in time.">{write && [...new Set(items.map(k => k.alg))].map(alg => <Button key={alg} onClick={() => rotate(alg)}>{'Rotate ' + alg}</Button>)}</Head>
    {!q.data ? <Wait on={q} /> : <Table name="Keys" rows={items} cols={[['Key', k => <code>{k.id}</code>], ['Algorithm', k => k.alg], ['State', k => <State of={k.state} />], ['Made', k => <When at={k.created_at} />], ['In use since', k => <When at={k.activated_at} />], ['Retired', k => <When at={k.retired_at} />],
      ['', k => write && <Button tone="danger" onClick={() => sureThen('Withdraw this key?', 'Do this only if it has leaked. Tokens signed with it stop working, and people may have to sign in again.', 'Withdraw', () => api('DELETE', p`keys/${k.id}`))}>Withdraw</Button>]]} />}
  </>;
}

// ------------------------------------------------------------------ audit log

const kindsOfEvents: [string, string][] = [['', 'Everything'], ['login.', 'Sign-ins'], ['session.', 'Sessions'], ['user.', 'People'], ['role.', 'Roles'], ['policy.', 'Policies'], ['client.', 'Clients'], ['key.', 'Keys'], ['settings.', 'Settings']];
export function Audit([type = '', actor = '', target = '', since = '', until = '', request = '']: string[]) {
  const list: Field[] = [{ name: 'type', label: 'Event', value: type, placeholder: 'login. or role.saved' }, { name: 'actor', label: 'Who', value: actor, placeholder: 'user:ID' }, { name: 'target', label: 'On', value: target, placeholder: 'user:ID' },
    { name: 'since', label: 'From', type: 'when', value: since }, { name: 'until', label: 'Until', type: 'when', value: until }, { name: 'request', label: 'Request', value: request, placeholder: 'X-Request-Id', help: 'What one request did, by the ID in its answer.' }];
  const query = { type, actor, target, since, until };
  const verify = async () => {
    const both = await attempt(() => Promise.all([api<Report>('POST', 'audit/verify', {}), get<Checkpoint>('audit/checkpoint')]));
    if (!both || both === true) return;
    const [r, c] = both;
    await ask({ title: r.ok ? 'The log is whole' : 'The log was changed', submit: 'Close', body: <><p className={r.ok ? 'notice' : 'error'}>{r.ok ? r.events + ' events under ' + r.seals + ' seals were checked.' : r.problem}</p>
      <p>Keep this checkpoint outside of Wardreeve. Checked against it, not even an administrator of the database can shorten the log unnoticed.</p><Copyable text={JSON.stringify(c, null, 2)} label="Checkpoint" /></> });
  };
  const go = (v: Record<string, any>) => { location.hash = at('audit', ...['type', 'actor', 'target', 'since', 'until', 'request'].map(k => v[k] ?? '')).replace(/\/+$/, ''); };
  return <>
    <Head title="Audit log" lead="Everything that was done, by whom and to what. Events are sealed one after another, so that nobody can change or remove one unnoticed; there is no way to edit them here.">
      <Button onClick={verify}>Verify</Button><Button onClick={() => attempt(() => download('audit/export', me().tenant.slug + '-audit.jsonl', query), 'The events were saved.')}>Export</Button></Head>
    <Row>{kindsOfEvents.map(([k, name]) => <a key={k} className="button small-button" aria-current={type === k ? 'true' : undefined} href={at('audit', k)}>{name}</a>)}</Row>
    <form key={[type, actor, target, since, until, request].join()} className="panel" onSubmit={ev => { ev.preventDefault(); const root = ev.currentTarget; attempt(async () => go(await read(root, list))); }}><div className="cols"><Fields list={list} /></div><button>Search</button></form>
    <Events path="audit" query={{ ...query, request }} none="No event matches." />
  </>;
}

// ------------------------------------------------------------------ tenants

export function Tenants() {
  const write = canAll('tenant:settings.write'), set = (t: Tenant, status: string) => api('PUT', p`tenants/${t.id}/status`, { status });
  const add = async () => {
    const t = await ask({
      title: 'New tenant', submit: 'Create', run: v => api('POST', 'tenants', { slug: v.slug, name: v.name, owner: { username: v.username, ...(v.email && { email: v.email }) } }),
      form: [{ name: 'slug', label: 'Short name', required: true, help: 'Part of its address; it cannot be changed.' }, { name: 'name', label: 'Name', required: true, max: 200 }, { name: 'username', label: 'Username of its owner', required: true }, { name: 'email', label: 'Email of its owner', type: 'email' }],
    });
    if (t?.link) await reveal('The invitation', 'Give this link to the owner of ' + t.name + '. It works once.', t.link);
    if (t) { toast(t.name + ' was created.'); refresh(); }
  };
  const limit = (t: Tenant) => {
    const field = (name: keyof Limits, label: string, help?: string): Field => ({ name, label, help, type: 'number', min: 0, value: t.limits?.[name] ?? 0 });
    return askThen({ title: 'Limits of ' + t.name, text: 'So that one tenant cannot take everything from the others. 0 means no limit. What it has already stays.', submit: 'Save', run: v => api('PUT', p`tenants/${t.id}/limits`, v),
      form: [field('requests_per_minute', 'Requests per minute', 'To each server. More are refused until the minute is over.'), field('users', 'Users'), field('applications', 'Applications'), field('relationships', 'Relationships')] });
  };
  return <>
    <Head title="Tenants" lead="Each tenant has its own people, applications, policies and keys. Administrators here can create and suspend tenants, and cannot see into them.">{write && <Button tone="primary" onClick={add}>New tenant</Button>}</Head>
    <Load of={() => get<Paged<Tenant>>('tenants')}>{q => <Table name="Tenants" rows={q.items} text={t => t.name + ' ' + t.slug} cols={[['Name', t => <strong>{t.name}</strong>], ['Short name', t => <code>{t.slug}</code>], ['State', t => <State of={t.status} />], ['Created', t => <When at={t.created_at} />],
      ['', t => t.slug !== me().tenant.slug && write && <Row><Button onClick={() => limit(t)}>Limits</Button>{(t.status === 'active' ? <Button tone="danger" onClick={() => sureThen('Suspend ' + t.name + '?', 'Nobody can sign in or be authorized there until you resume it.', 'Suspend', () => set(t, 'suspended'))}>Suspend</Button> : <Button onClick={() => act(() => set(t, 'active'))}>Resume</Button>)}</Row>]]} />}</Load>
  </>;
}
