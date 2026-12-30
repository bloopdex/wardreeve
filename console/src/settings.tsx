// The organization's settings, how people sign in, keys, and tenants.
import { useState } from 'react';
import { api, canAll, download, get, me, p, refresh, useData, type Paged } from './lib';
import type { Domain, Info, Tenant, Limits, TenantSettings } from './types';
import { ID } from './names';
import { clients } from './select';
import { Button, Fields, Head, Link, Load, Panel, Row, State, Table, Tag, Wait, When, act, ask, askThen, attempt, read, reveal, sureThen, toast, useUnsaved, type Field } from './ui';

// ------------------------------------------------------------------ settings of the tenant

type Section = { title: string; note?: string; fields: Field[] };
const sections = {
  organization: (s: TenantSettings): Section[] => [
    { title: 'Appearance', note: 'What people see on the sign-in pages. A button’s text turns black or white by itself, so that it can be read.', fields: [
      { name: 'branding.color', label: 'Color of buttons', placeholder: '#0b5a77', value: s.branding?.color }, { name: 'branding.support', label: 'Whom to ask for help', help: 'Shown on the sign-in pages.', max: 200, value: s.branding?.support }] },
    { title: 'Policies and records', fields: [
      { name: 'timezone', label: 'Time zone for policies', placeholder: 'Europe/Berlin', help: 'For rules about hours and weekdays. Empty means UTC.', value: s.timezone },
      { name: 'decisions.log_permits', label: 'Log permits too, not only refusals', type: 'check', value: s.decisions?.log_permits }, { name: 'decisions.log_inputs', label: 'Keep the questions, so that new policies can be tried on them', type: 'check', help: 'Questions can contain personal data.', value: s.decisions?.log_inputs },
      { name: 'decisions.retention_days', label: 'Days to keep decisions', type: 'number', help: 'Empty or 0 means the default.', value: s.decisions?.retention_days }, { name: 'governance.stale_days', label: 'Access counts as unused after so many days', type: 'number', help: 'Empty or 0 means 90.', value: s.governance?.stale_days }] },
  ],
  authentication: (s: TenantSettings): Section[] => [
    { title: 'Signing in', note: 'Passkeys always work, and count as two factors.', fields: [
      { name: 'login.mfa', label: 'Second factor', type: 'select', value: s.login?.mfa, options: [{ value: '', label: 'for everyone who administers something' }, { value: 'all', label: 'for everybody' }, { value: 'optional', label: 'only for those who set one up' }] },
      { name: 'login.risk', label: 'When a sign-in looks unusual', type: 'select', value: s.login?.risk, options: [{ value: '', label: 'record it' }, { value: 'step_up', label: 'ask for more proof' }, { value: 'block', label: 'ask for more proof, and refuse the most unusual' }] },
      { name: 'login.no_password', label: 'No passwords: people sign in with passkeys or through a provider', type: 'check', value: s.login?.no_password }, { name: 'login.email_code', label: 'People can sign in with a code sent by email', type: 'check', value: s.login?.email_code },
      { name: 'login.sms_code', label: 'Codes by text message as a second factor, for those who have no other', type: 'check', help: 'Text messages can be intercepted. Prefer passkeys and authenticator apps.', value: s.login?.sms_code }, { name: 'login.sign_up', label: 'Anybody can create an account', type: 'check', value: s.login?.sign_up }] },
    { title: 'Where people sign in', note: 'Applications can have sign-in pages of their own. Links in emails, such as those for a new password, lead to the application that you choose here.', fields: [
      { name: 'login.application', label: 'Application with its own sign-in pages (optional)', type: 'pick', from: clients(c => c.enabled && !!(c.settings.client_uri || c.settings.initiate_login_uri)), placeholder: 'Wardreeve’s own pages', value: s.login?.application, help: 'Only applications that say where their pages are can be chosen.' },
      { name: 'login.passkey_domain', label: 'Domain of passkeys (optional)', value: s.login?.passkey_domain, placeholder: 'example.com', help: 'A domain above the address of this server, so that a passkey works here and on the pages of your applications. It cannot be changed once people have passkeys.' }] },
    { title: 'Passwords', note: 'New passwords are also checked against a list of common ones, and against the name and address of the person.', fields: [
      { name: 'password.min_length', label: 'Shortest length', type: 'number', help: 'Empty or 0 means 15, or 8 for people with a second factor.', value: s.password?.min_length }, { name: 'password.max_age_days', label: 'Must be changed after so many days', type: 'number', help: 'Empty or 0 means never, which is what NIST SP 800-63B recommends.', value: s.password?.max_age_days },
      { name: 'password.blocked', label: 'Words that passwords must not contain', type: 'lines', value: s.password?.blocked }] },
    { title: 'Sessions', note: 'Applications can demand a second factor or a fresh sign-in on top: in their settings, in a client, or by a policy.', fields: [
      { name: 'session.idle_minutes', label: 'End after so many minutes without use', type: 'number', help: 'Empty or 0 means the default.', value: s.session?.idle_minutes }, { name: 'session.max_hours', label: 'End after so many hours in any case', type: 'number', help: 'Empty or 0 means the default.', value: s.session?.max_hours },
      { name: 'session.max_concurrent', label: 'Sessions one person may have at a time', type: 'number', help: 'Empty or 0 means any number; otherwise the oldest ends.', value: s.session?.max_concurrent }] },
  ],
};

function SettingsForm({ of, name }: { of: Section[]; name?: string }) {
  const write = canAll('tenant:settings.write'), all = of.flatMap(x => x.fields), [waiting, wait] = useState(false), [touched, touch] = useState(false), saved = useUnsaved(touched, 'What you have changed in the settings is not saved.');
  const own: Field[] = name === undefined ? [] : [{ name: 'name', label: 'Name of the organization', value: name, required: true, max: 200 }];
  return <form onInput={() => touch(true)} onSubmit={async ev => {
    ev.preventDefault();
    const root = ev.currentTarget;
    wait(true);
    await attempt(async () => {
      const settings: Record<string, any> = {};
      for (const [k, v] of Object.entries(await read(root, all))) {
        const [a, b] = k.split('.') as [string, string?];
        if (b) (settings[a] ??= {})[b] = v ?? ''; else settings[a] = v;
      }
      await api('PATCH', 'tenant', { ...await read(root, own), settings });
      saved.current = false;
      touch(false);
      refresh();
    }, 'The settings are saved.');
    wait(false);
  }}><fieldset className="plain" disabled={!write}>
    {own.length > 0 && <Panel title="General"><Fields list={own} /></Panel>}
    {of.map(x => <Panel key={x.title} title={x.title} note={x.note}><div className="cols"><Fields list={x.fields} /></div></Panel>)}
    {write && <p><button className="primary" disabled={waiting}>Save</button>{touched && <span className="small" role="status"> There are changes that are not saved.</span>}</p>}</fieldset></form>;
}

export function Organization() {
  const q = useData(() => Promise.all([get<Tenant>('tenant'), get<Paged<Domain>>('domains')]));
  if (!q.data) return <><Head title="Organization" /><Wait on={q} /></>;
  const [t, domains] = q.data, write = canAll('tenant:settings.write');
  const add = () => askThen({ title: 'Add a host name', form: [{ name: 'host', label: 'Host name', required: true, placeholder: 'login.example.com' }], submit: 'Add', run: v => api('POST', 'domains', v), done: 'Now publish the record that is shown beside it.' });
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

// ------------------------------------------------------------------ keys

export function Keys() {
  const q = useData(() => get<Paged<Info>>('keys')), write = canAll('tenant:keys.write'), items = q.data?.items ?? [];
  const rotate = (alg: string) => sureThen('Switch to the next ' + alg + ' key?', 'New tokens are signed with it. The old key still verifies until the last token it signed has expired.', 'Rotate', () => api('POST', 'keys/rotate', { alg }), 'New tokens are signed with the next key.');
  return <>
    <Head title="Signing keys" lead="Keys are rotated by themselves. The next key is published long before it is used, so that applications know it in time.">{write && [...new Set(items.map(k => k.alg))].map(alg => <Button key={alg} onClick={() => rotate(alg)}>{'Rotate ' + alg}</Button>)}</Head>
    {!q.data ? <Wait on={q} /> : <Table name="Keys" rows={items} cols={[['Key', k => <>{k.alg}<ID of={k.id} /></>], ['State', k => <State of={k.state} />], ['Made', k => <When at={k.created_at} />], ['In use since', k => <When at={k.activated_at} />], ['Retired', k => <When at={k.retired_at} />],
      ['', k => write && <Button tone="danger" onClick={() => sureThen('Withdraw this key?', 'Do this only if it has leaked. Tokens signed with it stop working, and people may have to sign in again.', 'Withdraw', () => api('DELETE', p`keys/${k.id}`), 'The key is withdrawn.')}>Withdraw</Button>]]} />}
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
