// The organization's settings, how people sign in, keys, and tenants.
import { api, canAll, download, get, me, p, refresh, useData, type Paged } from './lib';
import type { Domain, Info, MailText, Tenant, Limits, TenantSettings } from './types';
import { ID } from './names';
import { together } from './places';
import { clients } from './select';
import { Ago, Avatar, Button, Copyable, Empty, Go, Head, Lead, Load, Menu, Panel, Setting, Sheet, State, Table, Tag, Wait, When, act, ask, askThen, attempt, reveal, sureThen, toast, type Field, type Section } from './ui';
import { Icon } from './icons';

// ------------------------------------------------------------------ settings of the tenant

const sections = {
  organization: (s: TenantSettings, name: string): Section[] => [
    { title: 'General', fields: [{ name: 'name', label: 'Organization name', value: name, required: true, max: 200 }, { name: 'timezone', label: 'Time zone', placeholder: 'UTC', help: 'For policies about hours and weekdays, such as Europe/Berlin.', value: s.timezone }] },
    { title: 'Sign-in page', note: 'What people see when they sign in. The text on buttons turns black or white by itself, so that it stays readable.', fields: [
      { name: 'branding.color', label: 'Button color', placeholder: '#1a1f29', value: s.branding?.color, help: 'A color such as #0b5a77.' }, { name: 'branding.support', label: 'Help contact', help: 'Whom to ask when signing in fails. An address, a phone number or a sentence.', max: 200, value: s.branding?.support }] },
    { title: 'Decision log', note: 'Denied decisions are always recorded.', fields: [
      { name: 'decisions.log_permits', label: 'Also record allowed decisions', type: 'check', value: s.decisions?.log_permits }, { name: 'decisions.log_inputs', label: 'Keep the details of each question', type: 'check', help: 'New policies can then be tested against them. They can contain personal data.', value: s.decisions?.log_inputs },
      { name: 'decisions.retention_days', label: 'Keep decisions for', unit: 'days', placeholder: 'Default', type: 'number', value: s.decisions?.retention_days }] },
    { title: 'Accounts and records', fields: [
      { name: 'lifecycle.suspend_inactive_days', label: 'Suspend accounts unused for', unit: 'days', placeholder: 'Never', type: 'number', min: 14, value: s.lifecycle?.suspend_inactive_days, help: 'People get an email a week before. Accounts from your directory and the last owner stay.' },
      { name: 'lifecycle.self_delete', label: 'People may delete their own account', type: 'check', value: s.lifecycle?.self_delete },
      { name: 'audit.personal_days', label: 'Erase names and addresses from the audit log after', unit: 'days', placeholder: 'Never', type: 'number', min: 30, value: s.audit?.personal_days, help: 'The events themselves stay, and can still be verified.' }] },
    { title: 'Networks for administration', note: 'Whoever manages the organization has to be in one of them. Signing in to applications is not affected.', fields: [
      { name: 'administration.networks', label: 'Networks', type: 'lines', value: s.administration?.networks, placeholder: '203.0.113.0/24', help: 'One per line. Empty: from anywhere. The one you are in now has to be among them. If nobody can get in any more, “wardreeve tenant anywhere” on the server lifts it.' }] },
    { title: 'Governance', fields: [{ name: 'governance.stale_days', label: 'Access counts as unused after', unit: 'days', placeholder: '90', type: 'number', value: s.governance?.stale_days, help: 'Access insights point it out.' }] },
  ],
  authentication: (s: TenantSettings): Section[] => [
    { title: 'Methods', note: 'Passkeys always work, and count as two factors.', fields: [
      { name: 'login.no_password', label: 'Turn passwords off', type: 'check', value: s.login?.no_password, help: 'People sign in with a passkey or through an identity provider.' }, { name: 'login.email_code', label: 'Allow codes by email', type: 'check', value: s.login?.email_code },
      { name: 'login.sms_code', label: 'Allow text messages as a second factor', type: 'check', help: 'Only for people without another one. Text messages can be intercepted: prefer passkeys and authenticator apps.', value: s.login?.sms_code }, { name: 'login.sign_up', label: 'Let anybody create an account', type: 'check', value: s.login?.sign_up }] },
    { title: 'Protection', note: 'Applications and policies can ask for more on top.', fields: [
      { name: 'login.mfa', label: 'Two-factor authentication', type: 'select', value: s.login?.mfa, options: [{ value: '', label: 'Required for administrators' }, { value: 'all', label: 'Required for everybody' }, { value: 'optional', label: 'Optional' }] },
      { name: 'login.risk', label: 'When a sign-in looks unusual', type: 'select', value: s.login?.risk, options: [{ value: '', label: 'Record it' }, { value: 'step_up', label: 'Ask for more proof' }, { value: 'block', label: 'Ask for more proof, and refuse the most unusual' }] }] },
    { title: 'Passwords', note: 'New passwords are also checked against common ones and the person’s own name and address.', fields: [
      { name: 'password.min_length', label: 'Minimum length', unit: 'characters', placeholder: '15', type: 'number', help: 'By default 15, or 8 for people with a second factor.', value: s.password?.min_length }, { name: 'password.max_age_days', label: 'Expire after', unit: 'days', placeholder: 'Never', type: 'number', help: 'NIST SP 800-63B recommends that passwords do not expire.', value: s.password?.max_age_days },
      { name: 'password.blocked', label: 'Blocked words', type: 'lines', value: s.password?.blocked, help: 'One per line. Passwords must not contain them.' }] },
    { title: 'Sessions', note: 'How long a sign-in lasts.', fields: [
      { name: 'session.idle_minutes', label: 'End when unused for', unit: 'minutes', placeholder: 'Default', type: 'number', value: s.session?.idle_minutes }, { name: 'session.max_hours', label: 'End in any case after', unit: 'hours', placeholder: 'Default', type: 'number', value: s.session?.max_hours },
      { name: 'session.max_concurrent', label: 'Sessions per person', placeholder: 'Unlimited', type: 'number', help: 'With one more, the oldest ends.', value: s.session?.max_concurrent }] },
    { title: 'Your own sign-in pages', note: 'Applications can have sign-in pages of their own. Links in emails then lead to the application chosen here.', fields: [
      { name: 'login.application', label: 'Application (optional)', type: 'pick', from: clients(c => c.enabled && !!(c.settings.client_uri || c.settings.initiate_login_uri)), placeholder: 'Wardreeve’s own pages', value: s.login?.application, help: 'Only applications that say where their pages are can be chosen.' },
      { name: 'login.passkey_domain', label: 'Passkey domain (optional)', value: s.login?.passkey_domain, placeholder: 'example.com', help: 'A domain above the address of this server, so that a passkey works here and in your applications. It cannot be changed once people have passkeys.' }] },
  ],
};

/** Saves settings by their names, such as “login.mfa”. */
async function save(v: Record<string, any>, was: Tenant) {
  const settings: Record<string, any> = {}, { name, ...rest } = v;
  for (const [k, x] of Object.entries(rest)) {
    const [a, b] = k.split('.') as [string, string?];
    if (b) (settings[a] ??= {})[b] = x ?? ''; else settings[a] = x;
  }
  await api('PATCH', 'tenant', { ...(name !== undefined && { name }), settings }, undefined, was);
}
const SettingsForm = ({ of, was }: { of: Section[]; was: Tenant }) => <Sheet of={of} run={v => save(v, was)} disabled={!canAll('tenant:settings.write')} text="Your changes to the settings are not saved." />;

export function Organization() {
  const q = useData(() => Promise.all([get<Tenant>('tenant'), get<Paged<Domain>>('domains')])), head = <Head title="Settings" name="Organization settings" lead={<>Organization-wide settings of {me().tenant.name}.</>} />;
  if (!q.data) return <>{head}<Wait on={q} /></>;
  const [t, domains] = q.data, write = canAll('tenant:settings.write'), s = t.settings as TenantSettings;
  const add = () => askThen({ title: 'Add a domain', text: 'People can then reach this organization under your own host name.', form: [{ name: 'host', label: 'Host name', required: true, placeholder: 'login.example.com' }], submit: 'Add domain', run: v => api('POST', 'domains', v), done: 'Now publish the DNS record that is shown beside it.' });
  return <>{head}
    <SettingsForm key={JSON.stringify(t)} was={t} of={sections.organization(s, t.name)} />
    <div className="after-sheet">
      <Logo hash={s.branding?.logo} />
      {write && <Mails />}
      <Setting title="Domains" note="Your own host names for the sign-in pages. A passkey belongs to the host name where it was made.">
        {domains.items.length > 0 && <ul className="rows">{domains.items.map(d => <li key={d.host}><div className="grow"><p><code>{d.host}</code> {d.verified_at ? <Tag tone="good">Verified</Tag> : <Tag tone="warn">Not verified</Tag>}</p>
          {!d.verified_at && <><p className="small">Publish this TXT record in your DNS, then verify it.</p><p><Copyable line label="Name of the record" text={'_wardreeve-challenge.' + d.host} /></p><p><Copyable line label="Value of the record" text={d.token} /></p></>}</div>
          {write && <>{!d.verified_at && <Button onClick={() => act(() => api('POST', p`domains/${d.host}/verify`), d.host + ' is verified.')}>Verify</Button>}
            <Button tone="danger" icon="trash" label={'Remove ' + d.host} onClick={() => sureThen('Remove ' + d.host + '?', 'Passkeys that were made there stop working.', 'Remove', () => api('DELETE', p`domains/${d.host}`), 'The domain was removed.')} /></>}</li>)}</ul>}
        {!domains.items.length && <p className="none">Only the address of this server is used.</p>}{write && <p className="below-it"><Button icon="plus" onClick={add}>Add domain</Button></p>}</Setting>
      {canAll('tenant:export') && <Setting title="Data export" note="Everything about the organization except secrets, as one JSON object per line."><Button icon="download" onClick={() => attempt(() => download('export', me().tenant.slug + '.jsonl'), 'The export was saved.')}>Export data</Button></Setting>}
    </div>
  </>;
}

/** What mails say, in the words of the organization. */
function Mails() {
  const edit = (t: MailText) => askThen({
    title: t.title, submit: 'Save', done: 'The text was saved.', run: v => api('PUT', p`mail-texts/${t.name}`, v),
    text: <>These stand for values: {t.values.map((v, i) => <span key={v}>{i > 0 && ', '}<code>{'{' + v + '}'}</code></span>)}. {t.needs.length > 0 && <>The text needs {t.needs.map(v => '{' + v + '}').join(' and ')}. </>}A line whose value is empty is left out.</>,
    form: [...(t.subject || t.name !== 'sms_code' ? [{ name: 'subject', label: 'Subject', required: true, max: 200, value: t.subject } as Field] : []),
      { name: 'body', label: 'Text', type: 'textarea', rows: t.name === 'sms_code' ? 2 : 12, required: true, max: t.name === 'sms_code' ? 140 : 4000, value: t.body, help: 'Addresses of web pages are not allowed in it. {link} is the only one.' }],
  });
  return <Setting title="Mails" note="What the mails and text messages of this organization say, in your language and your words. Short descriptions of events, such as in security notices, stay English.">
    <Load of={() => get<Paged<MailText>>('mail-texts')}>{q => <ul className="rows">{q.items.map(t => <li key={t.name}><div className="grow"><p>{t.title} {t.own && <Tag>Your text</Tag>}</p><p className="small">{t.subject || t.body}</p></div>
      <Button label={'Edit ' + t.title} onClick={() => edit(t)}>Edit</Button>
      {t.own && <Button label={'Usual text for ' + t.title} onClick={() => sureThen('Go back to the usual text?', 'Yours is deleted.', 'Use the usual text', () => api('DELETE', p`mail-texts/${t.name}`), 'The usual text is back.')}>Reset</Button>}</li>)}</ul>}</Load></Setting>;
}

function Logo({ hash }: { hash?: string }) {
  const write = canAll('tenant:settings.write');
  const upload = async (file: File | undefined) => {
    if (!file) return;
    if (file.size > 256 * 1024) { toast('The picture is larger than 256 KiB.', true); return; }
    const address = await new Promise<string>((done, fail) => { const r = new FileReader(); r.onload = () => done(r.result as string); r.onerror = () => fail(r.error); r.readAsDataURL(file); });
    act(() => api('PUT', 'tenant/logo', { image: address.slice(address.indexOf(',') + 1) }), 'The logo is on the sign-in pages.');
  };
  return <Setting title="Logo" note="Shown on the sign-in pages, 40 pixels high. PNG or JPEG, at most 256 KiB. It is stored here, so no other server sees who signs in.">
    {hash ? <p className="logo-now"><img src={me().tenant.base + '/logo/' + hash} alt="The logo" height={40} /></p> : <p className="none">No logo; the pages show the organization’s name.</p>}
    {write && <div className="row"><label className="button file">{hash ? 'Replace logo' : 'Upload logo'}<input type="file" accept="image/png,image/jpeg" onChange={ev => { upload(ev.currentTarget.files?.[0]); ev.currentTarget.value = ''; }} /></label>
      {hash && <Button tone="danger" onClick={() => act(() => api('DELETE', 'tenant/logo'), 'The logo was removed.')}>Remove</Button>}</div>}</Setting>;
}

export const Authentication = () => <>
  <Head title="Sign-in rules" lead="How people prove who they are, and how long that lasts." tabs={together('authentication')}><Go to={['connections']} icon="connections">Identity providers</Go></Head>
  <Load of={() => get<Tenant>('tenant')}>{t => <SettingsForm key={JSON.stringify(t)} was={t} of={sections.authentication(t.settings as TenantSettings)} />}</Load></>;

// ------------------------------------------------------------------ keys

export function Keys() {
  const q = useData(() => get<Paged<Info>>('keys')), write = canAll('tenant:keys.write'), items = q.data?.items ?? [];
  const rotate = (alg: string) => sureThen('Rotate the ' + alg + ' key?', 'New tokens are signed with the next key. The old one still verifies until the last token it signed has expired.', 'Rotate', () => api('POST', 'keys/rotate', { alg }), 'New tokens are signed with the next key.');
  return <>
    <Head title={together('keys') ? 'Sign-in rules' : 'Signing keys'} name="Signing keys" tabs={together('keys')} />
    <Panel title="Signing keys" note="Tokens are signed with these. Keys rotate by themselves, and the next one is published long before it is used, so that applications know it in time." actions={write && <Menu label="Rotate key" button={<><Icon name="refresh" />Rotate key</>} className="" items={[...new Set(items.map(k => k.alg))].map(alg => ({ name: 'Rotate ' + alg, run: () => rotate(alg) }))} />}>
      {!q.data ? <Wait on={q} /> : <Table name="Keys" rows={items} called={k => k.alg + ' key'} menu={k => [write && { name: 'Revoke key', icon: 'trash', danger: true, run: () => sureThen('Revoke this key?', 'Do this only if it has leaked. Tokens signed with it stop working, and people may have to sign in again.', 'Revoke', () => api('DELETE', p`keys/${k.id}`), 'The key was revoked.') }]}
        cols={[['Key', k => <span className="name">{k.alg}<ID of={k.id} /></span>], ['Status', k => <State of={k.state} />], ['Created', k => <When at={k.created_at} />], ['Active since', k => <When at={k.activated_at} none="Not yet" />], ['Retired', k => <When at={k.retired_at} none="–" />]]} />}</Panel>
  </>;
}

// ------------------------------------------------------------------ tenants

export function Tenants() {
  const write = canAll('tenant:settings.write'), set = (t: Tenant, status: string) => api('PUT', p`tenants/${t.id}/status`, { status });
  const add = async () => {
    const t = await ask({
      title: 'Create a tenant', submit: 'Create tenant', run: v => api('POST', 'tenants', { slug: v.slug, name: v.name, owner: { username: v.username, ...(v.email && { email: v.email }) } }),
      form: [{ name: 'name', label: 'Name', required: true, max: 200 }, { name: 'slug', label: 'Short name', required: true, help: 'Part of its address; it cannot be changed.' }, { name: 'username', label: 'Username of its owner', required: true }, { name: 'email', label: 'Email of its owner', type: 'email' }],
    });
    if (t?.link) await reveal('Invitation link', 'Give this link to the owner of ' + t.name + '. It works once.', t.link);
    if (t) { toast(t.name + ' was created.'); refresh(); }
  };
  const limit = (t: Tenant) => {
    const field = (name: keyof Limits, label: string, help?: string): Field => ({ name, label, help, placeholder: 'No limit', type: 'number', min: 0, value: t.limits?.[name] || undefined });
    return askThen({ title: 'Limits of ' + t.name, text: 'So that one tenant cannot take everything from the others. Empty means no limit. What it has already stays.', submit: 'Save', run: v => api('PUT', p`tenants/${t.id}/limits`, v), done: 'The limits were saved.',
      form: [field('requests_per_minute', 'Requests per minute', 'To each server. More are refused until the minute is over.'), field('users', 'Users'), field('applications', 'Applications'), field('relationships', 'Relationships')] });
  };
  const remove = (t: Tenant) => askThen({ title: 'Delete ' + t.name + '?', danger: true, submit: 'Delete tenant', text: 'It is suspended now. When the days are over, its people, applications, keys and audit log are erased for good. Until then you can keep it.',
    form: [{ name: 'days', label: 'Erase after', unit: 'days', type: 'number', min: 1, value: 30, required: true }, { name: 'slug', label: 'Type its short name, ' + t.slug, required: true, autocomplete: 'off' }], run: v => api('PUT', p`tenants/${t.id}/deletion`, v), done: t.name + ' will be deleted.' });
  const doings = (t: Tenant) => t.delete_at ? [{ name: 'Keep it', icon: 'power' as const, run: () => act(() => api('DELETE', p`tenants/${t.id}/deletion`), t.name + ' stays. Resume it to open it again.') }] : [{ name: 'Limits', icon: 'settings' as const, run: () => limit(t) },
    t.status === 'active' ? { name: 'Suspend', icon: 'power' as const, danger: true, run: () => sureThen('Suspend ' + t.name + '?', 'Nobody can sign in or be authorized there until you resume it.', 'Suspend', () => set(t, 'suspended'), t.name + ' is suspended.') } : { name: 'Resume', icon: 'power' as const, run: () => act(() => set(t, 'active'), t.name + ' is active.') },
    { name: 'Delete', icon: 'trash' as const, danger: true, run: () => remove(t) }];
  const button = write && <Button tone="primary" icon="plus" onClick={add}>New tenant</Button>;
  return <>
    <Head title="Tenants" lead="Each tenant has its own people, applications, policies and keys. You can create, suspend and delete tenants here, but not see into them.">{button}</Head>
    <Load of={() => get<Paged<Tenant>>('tenants')}>{q => <Table name="Tenants" rows={q.items} text={t => t.name + ' ' + t.slug} called={t => t.name} none={<Empty icon="tenants" title="No tenants yet" action={button} />}
      menu={t => t.slug !== me().tenant.slug && write ? doings(t) : []}
      cols={[['Tenant', t => <Lead mark={<Avatar name={t.name} kind="app" />} note={t.slug}>{t.name}{t.slug === me().tenant.slug && <> <Tag>This one</Tag></>}</Lead>, t => t.name], ['Status', t => t.delete_at ? <Tag tone="bad">Deleted <Ago at={t.delete_at} /></Tag> : <State of={t.status} />, t => t.status], ['Created', t => <When at={t.created_at} />, t => t.created_at]]} />}</Load>
  </>;
}
