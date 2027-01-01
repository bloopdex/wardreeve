// The organization's settings, how people sign in, keys, and tenants.
import { api, canAll, download, get, me, p, refresh, useData, type Paged } from './lib';
import type { Domain, Info, MailText, Tenant, Limits, TenantSettings } from './types';
import { ID } from './names';
import { together } from './places';
import { clients } from './select';
import { Ago, Avatar, Button, Copyable, Empty, Go, Head, Lead, Load, Menu, Panel, Setting, Sheet, State, Table, Tag, Wait, When, act, ask, askThen, attempt, reveal, sureThen, toast, type Field, type Section } from './ui';
import { Icon } from './icons';
import { autonym, comma, languages, tr } from './i18n.ts';
import { useState } from 'react';

// ------------------------------------------------------------------ settings of the tenant

const sections = {
  organization: (s: TenantSettings, name: string): Section[] => [
    { title: tr`General`, fields: [{ name: 'name', label: tr`Organization name`, value: name, required: true, max: 200 }, { name: 'timezone', label: tr`Time zone`, placeholder: 'UTC', help: tr`For policies about hours and weekdays, such as Europe/Berlin.`, value: s.timezone }] },
    { title: tr`Languages`, note: tr`Everybody reads the pages and mails in their own language, as far as you offer it. English is the original. The others were translated by a machine, and nobody who speaks them has checked them yet.`, fields: [
      { name: 'languages.offered', label: tr`Offered`, type: 'checks', value: s.languages?.offered?.length ? s.languages.offered : every, options: every.map(k => ({ value: k, label: <span lang={k}>{autonym(k)}</span> })) },
      { name: 'languages.default', label: tr`Otherwise`, type: 'select', value: s.languages?.default ?? '', options: [{ value: '', label: tr`The first that is offered` }, ...every.map(k => ({ value: k, label: autonym(k) }))], help: tr`For people whose language is not known or not offered.` }] },
    { title: tr`Sign-in page`, note: tr`What people see when they sign in. The text on buttons turns black or white by itself, so that it stays readable.`, fields: [
      { name: 'branding.color', label: tr`Button color`, placeholder: '#1a1f29', value: s.branding?.color, help: tr`A color such as #0b5a77.` }, { name: 'branding.support', label: tr`Help contact`, help: tr`Whom to ask when signing in fails. An address, a phone number or a sentence.`, max: 200, value: s.branding?.support }] },
    { title: tr`Decision log`, note: tr`Denied decisions are always recorded.`, fields: [
      { name: 'decisions.log_permits', label: tr`Also record allowed decisions`, type: 'check', value: s.decisions?.log_permits }, { name: 'decisions.log_inputs', label: tr`Keep the details of each question`, type: 'check', help: tr`New policies can then be tested against them. They can contain personal data.`, value: s.decisions?.log_inputs },
      { name: 'decisions.retention_days', label: tr`Keep decisions for`, unit: tr`days`, placeholder: tr`Default`, type: 'number', value: s.decisions?.retention_days }] },
    { title: tr`Accounts and records`, fields: [
      { name: 'lifecycle.suspend_inactive_days', label: tr`Suspend accounts unused for`, unit: tr`days`, placeholder: tr`Never`, type: 'number', min: 14, value: s.lifecycle?.suspend_inactive_days, help: tr`People get an email a week before. Accounts from your directory and the last owner stay.` },
      { name: 'lifecycle.self_delete', label: tr`People may delete their own account`, type: 'check', value: s.lifecycle?.self_delete },
      { name: 'audit.personal_days', label: tr`Erase names and addresses from the audit log after`, unit: tr`days`, placeholder: tr`Never`, type: 'number', min: 30, value: s.audit?.personal_days, help: tr`The events themselves stay, and can still be verified.` },
      { name: 'audit.keep_days', label: tr`Delete events from the audit log after`, unit: tr`days`, placeholder: tr`Never`, type: 'number', min: 365, value: s.audit?.keep_days, help: tr`At least a year. They are gone for good: keep a copy elsewhere if a rule or a contract asks for longer.` }] },
    { title: tr`Networks for administration`, note: tr`Whoever manages the organization has to be in one of them. Signing in to applications is not affected.`, fields: [
      { name: 'administration.networks', label: tr`Networks`, type: 'lines', value: s.administration?.networks, placeholder: '203.0.113.0/24', help: tr`One per line. Empty: from anywhere. The one you are in now has to be among them. If nobody can get in any more, “wardreeve tenant anywhere” on the server lifts it.` }] },
    { title: tr`Governance`, fields: [{ name: 'governance.stale_days', label: tr`Access counts as unused after`, unit: tr`days`, placeholder: '90', type: 'number', value: s.governance?.stale_days, help: tr`Access insights point it out.` }] },
  ],
  authentication: (s: TenantSettings): Section[] => [
    { title: tr`Methods`, note: tr`Passkeys always work, and count as two factors.`, fields: [
      { name: 'login.no_password', label: tr`Turn passwords off`, type: 'check', value: s.login?.no_password, help: tr`People sign in with a passkey or through an identity provider.` }, { name: 'login.email_code', label: tr`Allow codes by email`, type: 'check', value: s.login?.email_code },
      { name: 'login.sms_code', label: tr`Allow text messages as a second factor`, type: 'check', help: tr`Only for people without another one. Text messages can be intercepted: prefer passkeys and authenticator apps.`, value: s.login?.sms_code }, { name: 'login.sign_up', label: tr`Let anybody create an account`, type: 'check', value: s.login?.sign_up }] },
    { title: tr`Protection`, note: tr`Applications and policies can ask for more on top.`, fields: [
      { name: 'login.mfa', label: tr`Two-factor authentication`, type: 'select', value: s.login?.mfa, options: [{ value: '', label: tr`Required for administrators` }, { value: 'all', label: tr`Required for everybody` }, { value: 'optional', label: tr`Optional` }] },
      { name: 'login.risk', label: tr`When a sign-in looks unusual`, type: 'select', value: s.login?.risk, options: [{ value: '', label: tr`Record it` }, { value: 'step_up', label: tr`Ask for more proof` }, { value: 'block', label: tr`Ask for more proof, and refuse the most unusual` }] }] },
    { title: tr`Passwords`, note: tr`New passwords are also checked against common ones and the person’s own name and address.`, fields: [
      { name: 'password.min_length', label: tr`Minimum length`, unit: tr`characters`, placeholder: '15', type: 'number', help: tr`By default 15, or 8 for people with a second factor.`, value: s.password?.min_length }, { name: 'password.max_age_days', label: tr`Expire after`, unit: tr`days`, placeholder: tr`Never`, type: 'number', help: tr`NIST SP 800-63B recommends that passwords do not expire.`, value: s.password?.max_age_days },
      { name: 'password.blocked', label: tr`Blocked words`, type: 'lines', value: s.password?.blocked, help: tr`One per line. Passwords must not contain them.` }] },
    { title: tr`Sessions`, note: tr`How long a sign-in lasts.`, fields: [
      { name: 'session.idle_minutes', label: tr`End when unused for`, unit: tr`minutes`, placeholder: tr`Default`, type: 'number', value: s.session?.idle_minutes }, { name: 'session.max_hours', label: tr`End in any case after`, unit: tr`hours`, placeholder: tr`Default`, type: 'number', value: s.session?.max_hours },
      { name: 'session.max_concurrent', label: tr`Sessions per person`, placeholder: tr`Unlimited`, type: 'number', help: tr`With one more, the oldest ends.`, value: s.session?.max_concurrent }] },
    { title: tr`Your own sign-in pages`, note: tr`Applications can have sign-in pages of their own. Links in emails then lead to the application chosen here.`, fields: [
      { name: 'login.application', label: tr`Application (optional)`, type: 'pick', from: clients(c => c.enabled && !!(c.settings.client_uri || c.settings.initiate_login_uri)), placeholder: tr`Wardreeve’s own pages`, value: s.login?.application, help: tr`Only applications that say where their pages are can be chosen.` },
      { name: 'login.passkey_domain', label: tr`Passkey domain (optional)`, value: s.login?.passkey_domain, placeholder: 'example.com', help: tr`A domain above the address of this server, so that a passkey works here and in your applications. It cannot be changed once people have passkeys.` }] },
  ],
};

/** All languages there are. The page itself knows only those that are offered. */
const every = ['en', 'ar', 'de', 'es', 'fr', 'ja', 'pt'];

/** Saves settings by their names, such as “login.mfa”. */
async function save(v: Record<string, any>, was: Tenant) {
  const settings: Record<string, any> = {}, { name, ...rest } = v;
  if (rest['languages.offered']?.length === every.length) rest['languages.offered'] = []; // also those that come later
  for (const [k, x] of Object.entries(rest)) {
    const [a, b] = k.split('.') as [string, string?];
    if (b) (settings[a] ??= {})[b] = x ?? ''; else settings[a] = x;
  }
  await api('PATCH', 'tenant', { ...(name !== undefined && { name }), settings }, undefined, was);
}
const SettingsForm = ({ of, was }: { of: Section[]; was: Tenant }) => <Sheet of={of} run={v => save(v, was)} disabled={!canAll('tenant:settings.write')} text={tr`Your changes to the settings are not saved.`} />;

export function Organization() {
  const q = useData(() => Promise.all([get<Tenant>('tenant'), get<Paged<Domain>>('domains')])), head = <Head title={tr`Settings`} name={tr`Organization settings`} lead={<>{tr`Organization-wide settings of ${me().tenant.name}.`}</>} />;
  if (!q.data) return <>{head}<Wait on={q} /></>;
  const [t, domains] = q.data, write = canAll('tenant:settings.write'), s = t.settings as TenantSettings;
  const add = () => askThen({ title: tr`Add a domain`, text: tr`People can then reach this organization under your own host name.`, form: [{ name: 'host', label: tr`Host name`, required: true, placeholder: 'login.example.com' }], submit: tr`Add domain`, run: v => api('POST', 'domains', v), done: tr`Now publish the DNS record that is shown beside it.` });
  return <>{head}
    <SettingsForm key={JSON.stringify({ ...t, settings: { ...s, branding: { ...s.branding, logo: undefined } } }) /* a new logo leaves what was typed */} was={t} of={sections.organization(s, t.name)} />
    <div className="after-sheet">
      <Logo hash={s.branding?.logo} />
      {write && <Mails />}
      <Setting title={tr`Domains`} note={tr`Your own host names for the sign-in pages. A passkey belongs to the host name where it was made.`}>
        {domains.items.length > 0 && <ul className="rows">{domains.items.map(d => <li key={d.host}><div className="grow"><p><code>{d.host}</code> {d.verified_at ? <Tag tone="good">{tr`Verified`}</Tag> : <Tag tone="warn">{tr`Not verified`}</Tag>}</p>
          {!d.verified_at && <><p className="small">{tr`Publish this TXT record in your DNS, then verify it.`}</p><p><Copyable line label={tr`Name of the record`} text={'_wardreeve-challenge.' + d.host} /></p><p><Copyable line label={tr`Value of the record`} text={d.token} /></p></>}</div>
          {write && <>{!d.verified_at && <Button onClick={() => act(() => api('POST', p`domains/${d.host}/verify`), tr`${d.host} is verified.`)}>{tr`Verify`}</Button>}
            <Button tone="danger" icon="trash" label={tr`Remove ${d.host}`} onClick={() => sureThen(tr`Remove ${d.host}?`, tr`Passkeys that were made there stop working.`, tr`Remove`, () => api('DELETE', p`domains/${d.host}`), tr`The domain was removed.`)} /></>}</li>)}</ul>}
        {!domains.items.length && <p className="none">{tr`Only the address of this server is used.`}</p>}{write && <p className="below-it"><Button icon="plus" onClick={add}>{tr`Add domain`}</Button></p>}</Setting>
      {canAll('tenant:export') && <Setting title={tr`Data export`} note={tr`Everything about the organization except secrets, as one JSON object per line.`}><Button icon="download" onClick={() => attempt(() => download('export', me().tenant.slug + '.jsonl'), tr`The export was saved.`)}>{tr`Export data`}</Button></Setting>}
    </div>
  </>;
}

/** What mails say, in the words of the organization. */
function Mails() {
  const [language, choose] = useState('');
  const edit = (t: MailText) => askThen({
    title: t.title, submit: tr`Save`, done: tr`The text was saved.`, run: v => api('PUT', p`mail-texts/${t.name}`, v, { language }),
    text: <>{tr`These stand for values: ${<>{t.values.map((v, i) => <span key={v}>{i > 0 && comma}<code>{'{' + v + '}'}</code></span>)}</>}.`}{t.needs.length > 0 && ' ' + tr`The text needs ${t.needs.map(v => '{' + v + '}').join(comma)}.`}{' '}{tr`A line whose value is empty is left out.`}</>,
    form: [...(t.subject || t.name !== 'sms_code' ? [{ name: 'subject', label: tr`Subject`, required: true, max: 200, value: t.subject } as Field] : []),
      { name: 'body', label: tr`Text`, type: 'textarea', rows: t.name === 'sms_code' ? 2 : 12, required: true, max: t.name === 'sms_code' ? 140 : 4000, value: t.body, help: tr`Addresses of web pages are not allowed in it. {link} is the only one.` }],
  });
  return <Setting title={tr`Mails`} note={tr`What the mails and text messages of this organization say, in your own words. Everybody gets them in their language. A text for all languages takes the place of all translations; one for a single language only of that one.`}>
    {languages.length > 1 && <p><label className="inline" htmlFor="mail-language">{tr`Language`}</label> <select id="mail-language" value={language} onChange={ev => choose(ev.currentTarget.value)}><option value="">{tr`All languages`}</option>{languages.map(k => <option key={k} value={k}>{autonym(k)}</option>)}</select></p>}
    <Load key={language} of={() => get<Paged<MailText>>('mail-texts', { language })}>{q => <ul className="rows">{q.items.map(t => <li key={t.name}><div className="grow"><p>{t.title} {t.own && <Tag>{language && !t.language ? tr`Your text for all languages` : tr`Your text`}</Tag>}</p><p className="small" lang={t.language} dir="auto">{t.subject || t.body}</p></div>
      <Button label={tr`Edit ${t.title}`} onClick={() => edit(t)}>{tr`Edit`}</Button>
      {t.own && (t.language ?? '') === language && <Button label={tr`Usual text for ${t.title}`} onClick={() => sureThen(tr`Go back to the usual text?`, tr`Yours is deleted.`, tr`Use the usual text`, () => api('DELETE', p`mail-texts/${t.name}`, undefined, { language }), tr`The usual text is back.`)}>{tr`Reset`}</Button>}</li>)}</ul>}</Load></Setting>;
}

function Logo({ hash }: { hash?: string }) {
  const write = canAll('tenant:settings.write');
  const upload = async (file: File | undefined) => {
    if (!file) return;
    if (file.size > 256 * 1024) { toast(tr`The picture is larger than 256 KiB.`, true); return; }
    const address = await new Promise<string>((done, fail) => { const r = new FileReader(); r.onload = () => done(r.result as string); r.onerror = () => fail(r.error); r.readAsDataURL(file); });
    act(() => api('PUT', 'tenant/logo', { image: address.slice(address.indexOf(',') + 1) }), tr`The logo is on the sign-in pages.`);
  };
  return <Setting title={tr`Logo`} note={tr`Shown on the sign-in pages, 40 pixels high. PNG or JPEG, at most 256 KiB. It is stored here, so no other server sees who signs in.`}>
    {hash ? <p className="logo-now"><img src={me().tenant.base + '/logo/' + hash} alt={tr`The logo`} height={40} /></p> : <p className="none">{tr`No logo; the pages show the organization’s name.`}</p>}
    {write && <div className="row"><label className="button file">{hash ? tr`Replace logo` : tr`Upload logo`}<input type="file" accept="image/png,image/jpeg" onChange={ev => { upload(ev.currentTarget.files?.[0]); ev.currentTarget.value = ''; }} /></label>
      {hash && <Button tone="danger" onClick={() => act(() => api('DELETE', 'tenant/logo'), tr`The logo was removed.`)}>{tr`Remove`}</Button>}</div>}</Setting>;
}

export const Authentication = () => <>
  <Head title={tr`Sign-in rules`} lead={tr`How people prove who they are, and how long that lasts.`} tabs={together('authentication')}><Go to={['connections']} icon="connections">{tr`Identity providers`}</Go></Head>
  <Load of={() => get<Tenant>('tenant')}>{t => <SettingsForm key={JSON.stringify(t)} was={t} of={sections.authentication(t.settings as TenantSettings)} />}</Load></>;

// ------------------------------------------------------------------ keys

export function Keys() {
  const q = useData(() => get<Paged<Info>>('keys')), write = canAll('tenant:keys.write'), items = q.data?.items ?? [];
  const rotate = (alg: string) => sureThen(tr`Rotate the ${alg} key?`, tr`New tokens are signed with the next key. The old one still verifies until the last token it signed has expired.`, tr`Rotate`, () => api('POST', 'keys/rotate', { alg }), tr`New tokens are signed with the next key.`);
  return <>
    <Head title={together('keys') ? tr`Sign-in rules` : tr`Signing keys`} name={tr`Signing keys`} tabs={together('keys')} />
    <Panel title={tr`Signing keys`} note={tr`Tokens are signed with these. Keys rotate by themselves, and the next one is published long before it is used, so that applications know it in time.`} actions={write && <Menu label={tr`Rotate key`} button={<><Icon name="refresh" />{tr`Rotate key`}</>} className="" items={[...new Set(items.map(k => k.alg))].map(alg => ({ name: tr`Rotate ${alg}`, run: () => rotate(alg) }))} />}>
      {!q.data ? <Wait on={q} /> : <Table name={tr`Keys`} rows={items} called={k => tr`${k.alg} key`} menu={k => [write && { name: tr`Revoke key`, icon: 'trash', danger: true, run: () => sureThen(tr`Revoke this key?`, tr`Do this only if it has leaked. Tokens signed with it stop working, and people may have to sign in again.`, tr`Revoke`, () => api('DELETE', p`keys/${k.id}`), tr`The key was revoked.`) }]}
        cols={[[tr`Key`, k => <span className="name">{k.alg}<ID of={k.id} /></span>], [tr`Status`, k => <State of={k.state} />], [tr`Created`, k => <When at={k.created_at} />], [tr`Active since`, k => <When at={k.activated_at} none={tr`Not yet`} />], [tr`Retired`, k => <When at={k.retired_at} none="–" />]]} />}</Panel>
  </>;
}

// ------------------------------------------------------------------ tenants

export function Tenants() {
  const write = canAll('tenant:settings.write'), set = (t: Tenant, status: string) => api('PUT', p`tenants/${t.id}/status`, { status });
  const add = async () => {
    const t = await ask({
      title: tr`Create a tenant`, submit: tr`Create tenant`, run: v => api('POST', 'tenants', { slug: v.slug, name: v.name, owner: { username: v.username, ...(v.email && { email: v.email }) } }),
      form: [{ name: 'name', label: tr`Name`, required: true, max: 200 }, { name: 'slug', label: tr`Short name`, required: true, help: tr`Part of its address; it cannot be changed.` }, { name: 'username', label: tr`Username of its owner`, required: true }, { name: 'email', label: tr`Email of its owner`, type: 'email' }],
    });
    if (t?.link) await reveal(tr`Invitation link`, tr`Give this link to the owner of ${t.name}. It works once.`, t.link);
    if (t) { toast(tr`${t.name} was created.`); refresh(); }
  };
  const limit = (t: Tenant) => {
    const field = (name: keyof Limits, label: string, help?: string): Field => ({ name, label, help, placeholder: tr`No limit`, type: 'number', min: 0, value: t.limits?.[name] || undefined });
    return askThen({ title: tr`Limits of ${t.name}`, text: tr`So that one tenant cannot take everything from the others. Empty means no limit. What it has already stays.`, submit: tr`Save`, run: v => api('PUT', p`tenants/${t.id}/limits`, v), done: tr`The limits were saved.`,
      form: [field('requests_per_minute', tr`Requests per minute`, tr`To each server. More are refused until the minute is over.`), field('users', tr`Users`), field('applications', tr`Applications`), field('relationships', tr`Relationships`)] });
  };
  const remove = (t: Tenant) => askThen({ title: tr`Delete ${t.name}?`, danger: true, submit: tr`Delete tenant`, text: tr`It is suspended now. When the days are over, its people, applications, keys and audit log are erased for good. Until then you can keep it.`,
    form: [{ name: 'days', label: tr`Erase after`, unit: tr`days`, type: 'number', min: 1, value: 30, required: true }, { name: 'slug', label: tr`Type its short name, ${t.slug}`, required: true, autocomplete: 'off' }], run: v => api('PUT', p`tenants/${t.id}/deletion`, v), done: tr`${t.name} will be deleted.` });
  const doings = (t: Tenant) => t.delete_at ? [{ name: tr`Keep it`, icon: 'power' as const, run: () => act(() => api('DELETE', p`tenants/${t.id}/deletion`), tr`${t.name} stays. Resume it to open it again.`) }] : [{ name: tr`Limits`, icon: 'settings' as const, run: () => limit(t) },
    t.status === 'active' ? { name: tr`Suspend`, icon: 'power' as const, danger: true, run: () => sureThen(tr`Suspend ${t.name}?`, tr`Nobody can sign in or be authorized there until you resume it.`, tr`Suspend`, () => set(t, 'suspended'), tr`${t.name} is suspended.`) } : { name: tr`Resume`, icon: 'power' as const, run: () => act(() => set(t, 'active'), tr`${t.name} is active.`) },
    { name: tr`Delete`, icon: 'trash' as const, danger: true, run: () => remove(t) }];
  const button = write && <Button tone="primary" icon="plus" onClick={add}>{tr`New tenant`}</Button>;
  return <>
    <Head title={tr`Tenants`} lead={tr`Each tenant has its own people, applications, policies and keys. You can create, suspend and delete tenants here, but not see into them.`}>{button}</Head>
    <Load of={() => get<Paged<Tenant>>('tenants')}>{q => <Table name={tr`Tenants`} rows={q.items} text={t => t.name + ' ' + t.slug} called={t => t.name} none={<Empty icon="tenants" title={tr`No tenants yet`} action={button} />}
      menu={t => t.slug !== me().tenant.slug && write ? doings(t) : []}
      cols={[[tr`Tenant`, t => <Lead mark={<Avatar name={t.name} kind="app" />} note={t.slug}>{t.name}{t.slug === me().tenant.slug && <> <Tag>{tr`This one`}</Tag></>}</Lead>, t => t.name], [tr`Status`, t => t.delete_at ? <Tag tone="bad">{tr`Deleted ${<Ago at={t.delete_at} />}`}</Tag> : <State of={t.status} />, t => t.status], [tr`Created`, t => <When at={t.created_at} />, t => t.created_at]]} />}</Load>
  </>;
}
