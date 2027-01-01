// Identity providers: what can be connected, connecting it step by step, and what is connected.
import { useState } from 'react';
import { api, at, canAll, change, can, get, go, p, partsOf, refresh, settingsOf, wrong, type Paged } from './lib';
import type { Catalog, ConnectionInfo, Identity, Offer, Trial } from './types';
import { Events } from './events';
import { Brand } from './brands';
import { Icon } from './icons';
import { Named, Values } from './names';
import { Pairs, Value, groups, type Common } from './select';
import { Button, Copyable, Empty, Facts, Go, Head, Lead, Link, Load, Menu, Out, Panel, Segments, Table, Tag, Tags, Technical, Wizard, act, ask, askThen, attempt, sure, toast, type Action, type Field } from './ui';
import { locale, tr } from './i18n.ts';

/** How far a provider was tried by this project, in words that promise no more than that. */
const tried: Record<string, [string, 'good' | 'warn' | undefined]> = { tested: [tr`Tested`, 'good'], untested: [tr`Not verified`, 'warn'], generic: [tr`Standard protocol`, undefined], unavailable: [tr`Not available`, undefined] };
const Tried = ({ of }: { of: Offer }) => <Tag tone={tried[of.status]?.[1]}>{tried[of.status]?.[0] ?? of.status}</Tag>;

export function Connections([id, part]: string[]) {
  if (id === 'new' && !part) return <Choose />;
  if (id === 'new') return <Load of={() => Promise.all([get<Catalog>('connections/catalog'), get<Paged<ConnectionInfo>>('connections')])}>{([c, l]) => {
    const offer = c.items.find(o => o.key === part && o.kind);
    return offer ? <Connect offer={offer} callback={c.callback_url} others={l.items} /> : <><Head title={tr`Connect a provider`} up={[tr`Identity providers`, 'connections']} /><Empty icon="connections" title={tr`This provider cannot be connected`} action={<Go to={['connections', 'new']}>{tr`All providers`}</Go>} /></>;
  }}</Load>;
  return id ? <Load of={() => Promise.all([get<Catalog>('connections/catalog'), get<ConnectionInfo>(p`connections/${id}`)])} on={[id]}>{([c, x]) => part === 'edit' ? <Connect offer={offerOf(c, x)} callback={c.callback_url} others={[]} old={x} /> : <One of={x} offer={offerOf(c, x)} />}</Load> : <List />;
}

/** The entry of the catalog a connection was made from. What does not fit its form is edited as the general kind. */
function offerOf(c: Catalog, x: ConnectionInfo): Offer {
  const o = c.items.find(o => o.key === x.provider && o.kind === x.kind);
  return o && partsOf(o, x.settings.issuer ?? '') ? o : c.items.find(o => o.key === x.kind)!;
}
const Enabled = ({ c }: { c: ConnectionInfo }) => c.enabled ? <Tag tone="good">{tr`Enabled`}</Tag> : <Tag>{tr`Disabled`}</Tag>;
/** What one can do with a provider, in its row and on its page. */
function doings(c: ConnectionInfo): Action[] {
  const path = p`connections/${c.id}`, dir = c.kind === 'ldap';
  if (!canAll('tenant:connections.write')) return [];
  // Ending sessions is another right than managing providers.
  const out: Field[] = canAll('tenant:settings.write') ? [{ name: 'sessions', label: tr`Sign out everybody who came through it`, type: 'check', help: tr`For when the provider was taken over. Without this, whoever is signed in stays signed in.` }] : [];
  const off = async (v: { sessions?: boolean }) => { await api('PATCH', path, { enabled: false }); if (v.sessions) await api('DELETE', path + '/sessions'); };
  return [c.settings.client_auth ? { name: tr`New key`, icon: 'refresh', run: async () => { if (await sure(tr`Make a new key?`, tr`The old one stops at once. People may not be able to sign in through the provider until it has read the new one, which most do by themselves.`, tr`New key`, () => api('PATCH', path, { secret: '' }), tr`There is a new key.`)) refresh(); } } : { name: dir ? tr`New password` : tr`New client secret`, icon: 'refresh', run: () => askThen({ title: dir ? tr`Replace the password` : tr`Replace the client secret`, submit: tr`Replace`, done: tr`The new one is used from now on.`, text: tr`It replaces the saved one at once. Create the new one at the provider first, and remove the old one there afterwards.`, form: [{ name: 'secret', label: dir ? tr`Password of the search account` : tr`Client secret`, type: 'password', autocomplete: 'new-password', required: true }, ends()], run: ({ secret, secret_expires_on: day }) => api('PATCH', path, { secret, settings: { secret_expires_on: day || null } }) }) },
    c.enabled ? { name: tr`Disable`, icon: 'power', run: () => askThen({ title: tr`Disable ${c.name}?`, text: tr`People can no longer sign in through it until you enable it again.`, submit: tr`Disable`, danger: true, form: out, run: off, done: tr`${c.name} is disabled.` }) } : { name: tr`Enable`, icon: 'power', run: () => act(() => api('PATCH', path, { enabled: true }), tr`${c.name} is enabled.`) },
    { name: tr`Remove`, icon: 'trash', danger: true, run: async () => { if (await ask({ title: tr`Remove ${c.name}?`, text: tr`People can no longer sign in through it. Their accounts stay, and whoever has no other way to sign in needs a recovery link.`, submit: tr`Remove`, danger: true, form: out, run: async v => { if (v.sessions) await off(v); await api('DELETE', path); }, done: tr`${c.name} was removed.` })) { go('connections'); refresh(); } } }];
}
function List() {
  const write = canAll('tenant:connections.write'), add = write && <Go tone="primary" icon="plus" to={['connections', 'new']}>{tr`Connect provider`}</Go>;
  return <>
    <Head title={tr`Identity providers`} lead={tr`Let people sign in with accounts they already have, such as Google, Microsoft or your company directory.`}>{add}</Head>
    <Load of={() => get<Paged<ConnectionInfo>>('connections')}>{q => <><Table name={tr`Identity providers`} rows={q.items} text={c => c.name + ' ' + (c.settings.domains ?? []).join(' ')} called={c => c.name} none={<Empty icon="connections" title={tr`No providers connected`} action={add}>{tr`People sign in with accounts of this organization. Connect a provider to let them use an account they already have.`}</Empty>}
      menu={c => [{ name: tr`Open`, icon: 'arrow', to: at('connections', c.id) }, write && { name: tr`Edit`, icon: 'edit', to: at('connections', c.id, 'edit') }, ...doings(c)]} cols={[
        [tr`Provider`, c => <Lead mark={<Brand of={c.provider} size={24} />} note={c.kind === 'ldap' ? c.settings.ldap?.url : c.settings.issuer}><Link to={['connections', c.id]}>{c.name}</Link></Lead>, c => c.name], [tr`Status`, c => <Enabled c={c} />, c => +!c.enabled],
        [tr`Email domains`, c => c.settings.domains?.length ? c.settings.domains.join(', ') : <span className="none">{tr`Any`}</span>], [tr`First sign-in`, c => c.settings.existing_only ? tr`Needs an existing account` : tr`Creates an account`]]} />
      {q.items.length > 0 && <p className="small">{tr`Someone who already has an account here is joined to it by email address only if the provider has verified the address, speaks for its domain, and the account administers nothing.`}</p>}</>}</Load>
  </>;
}

const groupsOf: [string, string, (o: Offer) => boolean][] = [['', tr`All`, () => true], ['social', tr`Social`, o => ['google', 'github', 'apple', 'gitlab', 'linkedin', 'discord', 'facebook', 'microsoft'].includes(o.key)], ['work', tr`Workforce`, o => ['entra', 'okta', 'auth0', 'ldap', 'ad', 'google', 'microsoft'].includes(o.key)], ['any', tr`Any standard`, o => ['oidc', 'saml', 'ldap', 'oauth2'].includes(o.key)]];
function Choose() {
  const [q, look] = useState(''), [only, pick] = useState('');
  return <>
    <Head title={tr`Connect a provider`} up={[tr`Identity providers`, 'connections']} lead={tr`Choose where people have their accounts. The next steps ask only for what that provider needs.`} />
    <div className="toolbar"><div className="find-in" role="search"><Icon name="search" /><input type="search" aria-label={tr`Search providers`} placeholder={tr`Search providers`} value={q} onChange={ev => look(ev.target.value)} /></div><Segments label={tr`Kind of provider`} now={only} set={pick} list={groupsOf.map(([k, name]) => [k, name])} /></div>
    <Load of={() => get<Catalog>('connections/catalog')}>{c => { const list = c.items.filter(o => groupsOf.find(g => g[0] === only)![2](o) && (o.name + ' ' + o.description + ' ' + o.key).toLowerCase().includes(q.trim().toLowerCase())); return <>{list.length ? <ul className="offers">{list.filter(o => o.kind).map(o => <li key={o.key}><a href={at('connections', 'new', o.key)}><Brand of={o.key} size={28} /><strong>{o.name}</strong><p>{o.description}</p><Tried of={o} /></a></li>)}</ul> : <Empty icon="search" title={tr`No provider matches`}>{tr`Any provider that speaks OpenID Connect can be connected as “OpenID Connect”.`}</Empty>}
      {list.some(o => !o.kind) && <Panel title={tr`Not available`}><ul className="rows">{list.filter(o => !o.kind).map(o => <li key={o.key}><Brand of={o.key} size={24} /><div><strong>{o.name}</strong><p className="small">{o.note}</p></div></li>)}</ul></Panel>}
      <p className="small">{tr`“Tested” means that this project’s own tests run against such software. “Standard protocol” and “Not verified” mean that it follows a general standard or the provider’s documentation, and was not run against the real service: try them with an account of your own before people depend on them.`}</p></>; }}</Load>
  </>;
}

// ------------------------------------------------------------------ connecting and changing

const input = (f: Offer['fields'][number], value: unknown, keeps: boolean): Field => ({
  name: 'f.' + f.key, label: f.label, placeholder: f.placeholder, value, required: f.required && !(f.goes === 'secret' && keeps), help: f.goes === 'secret' && keeps ? tr`It is saved and not shown. Leave this empty to keep it, or enter a new one.` : f.help,
  type: f.type === 'secret' ? 'password' : f.type === 'url' ? 'text' : f.type === 'long' ? 'textarea' : f.type === 'yes' ? 'check' : 'text', autocomplete: f.type === 'secret' ? 'new-password' : 'off', rows: 5,
});

/** Nobody but the provider knows when its secret ends, so whoever makes it says so. */
const ends = (value?: string): Field => ({ name: 'secret_expires_on', label: tr`Last day of the secret (optional)`, type: 'date', value, help: tr`If the provider lets it expire, as Microsoft Entra ID does. Administrators are reminded in the month before.` });

/** The short name, with the address that it makes, which goes to the provider. */
function Slug({ id, name, value, callback, taken }: Common & { value: string; callback: string; taken: string[] }) {
  const [now, set] = useState(value), fine = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(now);
  return <><Value name={name} value={now} problem={!fine ? tr`The short name has lower-case letters, digits and “-”.` : taken.includes(now) ? tr`There is already a provider with the short name “${now}”.` : undefined} />
    <input id={id} value={now} maxLength={40} autoComplete="off" spellCheck={false} onChange={ev => set(ev.target.value.trim().toLowerCase())} aria-describedby={id + 'h'} /><p id={id + 'h'} className="small">{tr`${callback ? (tr`Part of the redirect URI.` + ' ') : ''}It cannot be changed later.`}</p>
    {callback && <><p className="field-title">{tr`Redirect URI`}</p><p className="small">{tr`Register it at the provider, exactly as it is here.`}</p><Copyable label={tr`Redirect URI`} text={callback.replace('{slug}', now || '…')} /></>}</>;
}

function Trials({ of }: { of: Trial[] }) {
  return <ul className="checks" aria-label={tr`What the check found`}>{of.map(t => <li key={t.what} className={t.result === 'ok' ? 'good' : t.result === 'failed' ? 'bad' : 'warn'}><Icon name={t.result === 'ok' ? 'ok' : t.result === 'failed' ? 'no' : 'alert'} /><strong>{t.what}</strong><span>{t.result === 'ok' ? tr`Works.` + ' ' : t.result === 'failed' ? tr`Failed.` + ' ' : (tr`Not certain.` + ' ')}{t.detail}</span></li>)}</ul>;
}
function Check({ body }: { body: () => unknown }) {
  const [found, tell] = useState<Trial[] | null>(null);
  return <div aria-live="polite"><p><Button icon="refresh" onClick={async () => { tell(null); const r = await attempt(() => api<Paged<Trial>>('POST', 'connections/check', body())); if (r && r !== true) tell(r.items); }}>{tr`Test connection`}</Button></p>
    {found && <><Trials of={found} />{found.some(t => t.result === 'failed') && <p className="warning">{tr`People could not sign in like this. Go back and correct it, or save it disabled.`}</p>}</>}</div>;
}

const Day = ({ of }: { of: string }) => <time dateTime={of}>{new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeZone: 'UTC' }).format(new Date(of))}</time>;

/** The name inside a sentence: the general entry is called “Another provider”. */
const title = (o: Offer) => o.key === 'oidc' ? tr`another provider` : o.name;
function Connect({ offer, callback, others, old }: { offer: Offer; callback: string; others: ConnectionInfo[]; old?: ConnectionInfo }) {
  const s = old?.settings ?? {}, parts = partsOf(offer, s.issuer ?? '') ?? {}, taken = others.map(x => x.slug), dir = offer.kind === 'ldap';
  const first = (n = 1): string => { const x = offer.key + (n > 1 ? n : ''); return taken.includes(x) ? first(n + 1) : x; };
  const start: Record<string, any> = { name: old?.name ?? offer.name, slug: old?.slug ?? first(), enabled: old?.enabled ?? true, scopes: s.scopes ?? offer.scopes, domains: s.domains ?? [], existing_only: s.existing_only, trust_email: s.trust_email, hidden: s.hidden, mfa: s.mfa ?? '', group_claim: s.group_claim, groups: s.groups, attributes: s.attributes, secret_expires_on: s.secret_expires_on, client_auth: s.client_auth ?? '' }, saved = !!old?.has_secret && !s.client_auth;
  for (const f of offer.fields) if (f.goes !== 'secret') start['f.' + f.key] = f.goes === 'issuer' ? parts[f.key] ?? (f.key === 'server' && offer.key === 'gitlab' ? 'gitlab.com' : '') : f.goes === 'ldap' ? ((s.ldap ?? offer.ldap) as Record<string, any> | undefined)?.[f.key] : (s as Record<string, any>)[f.key];
  const body = (d: Record<string, any>) => ({ ...(old && { id: old.id }), slug: d.slug, kind: offer.kind, name: d.name, settings: settingsOf(offer, d, old?.settings), ...(d['f.secret'] && d.client_auth !== 'key' && { secret: d['f.secret'] }), enabled: d.enabled });
  const list = (advanced: boolean, d: Record<string, any>) => offer.fields.filter(f => f.advanced === advanced).map(f => { const x = input(f, d['f.' + f.key], saved); return f.goes === 'secret' && offer.kind === 'oidc' ? { ...x, required: false } : x; });
  return <>
    <Head name={old ? tr`Edit ${old.name}` : tr`Connect ${title(offer)}`} mark={<Brand of={offer.key} size={32} />} title={old ? tr`Edit ${old.name}` : tr`Connect ${title(offer)}`} up={old ? [[tr`Identity providers`, 'connections'], [old.name, 'connections', old.id]] : [[tr`Identity providers`, 'connections'], [tr`Connect a provider`, 'connections', 'new']]} lead={offer.description} />
    <Wizard start={start} begun={!!old} submit={old ? tr`Save changes` : tr`Connect provider`} text={tr`What you entered about the provider is not saved.`} run={async d => {
      const { id, ...b } = body(d) as Record<string, any>;
      const x = old ? await api<ConnectionInfo>('PATCH', p`connections/${old.id}`, { ...b, settings: change(old.settings, b.settings) }, undefined, old) : await api<ConnectionInfo>('POST', 'connections', b);
      toast(old ? tr`The provider was changed.` : x.enabled ? tr`The provider is connected. Try it now with your own account.` : tr`The provider was saved, but is disabled.`);
      go('connections', x.id);
      refresh();
    }} steps={d => [
      { title: tr`Prepare`, note: <>{offer.note} {offer.console && <Out href={offer.console}>{tr`Open ${offer.name}`}</Out>}</>, body: <ol className="prepare">{offer.steps.map(x => <li key={x}>{x}</li>)}</ol>, form: [
        { name: 'name', label: dir ? tr`Name` : tr`Button name`, value: d.name, required: true, max: 100, help: dir ? tr`People do not see it: they use the ordinary fields for name and password.` : tr`People read “Continue with …” on the sign-in page.` },
        !old ? { name: 'slug', label: tr`Short name`, type: 'own', view: c => <Slug {...c} value={d.slug} taken={taken} callback={dir ? '' : callback} /> } : !dir && { name: 'slug', label: tr`Redirect URI`, type: 'own', parts: true, view: c => <><Value name={c.name} value={old.slug} /><Copyable label={tr`Redirect URI`} text={callback.replace('{slug}', old.slug)} /></> }] },
      { title: tr`Credentials`, note: dir ? tr`How Wardreeve reaches the directory.` : tr`What you copied from the provider.`, form: [...list(false, d), ends(d.secret_expires_on)], advanced: [...list(true, d), offer.kind === 'oidc' && { name: 'client_auth', label: tr`How Wardreeve proves itself`, type: 'select', value: d.client_auth, options: [{ value: '', label: tr`With the client secret` }, { value: 'key', label: tr`With a key of its own, without a secret` }], help: tr`A key cannot be copied and does not expire. The provider has to support “private_key_jwt”; it reads the public key at an address that you see after saving.` }, offer.kind === 'oidc' && { name: 'scopes', label: tr`Requested scopes`, type: 'lines', value: d.scopes, help: tr`One per line. “openid” has to be among them.` }],
        check: v => { if (v.client_auth === 'key' ? v.secret_expires_on : offer.kind === 'oidc' && !v['f.secret'] && !saved && offer.fields.some(f => f.goes === 'secret' && f.required)) throw wrong(v.client_auth ? tr`A key does not expire. Remove the last day of the secret.` : tr`Enter the client secret, or choose a key under “Advanced”.`); for (const f of offer.fields) if (f.pattern && !new RegExp('^(' + f.pattern + ')$').test(String(v['f.' + f.key]).replace(/^https?:\/\//, '').replace(/\/+$/, ''))) throw wrong(tr`“${f.label}” does not look right. ${f.help}`); } },
      { title: tr`People`, note: tr`Who may sign in through it, and what they get.`, form: [
        { name: 'domains', label: tr`Trusted email domains (optional)`, type: 'lines', value: d.domains, placeholder: 'example.com', help: tr`One per line. A verified address in one of them joins people to the account they already have here. List only domains that belong to you: whoever controls the provider can sign in as these people.` },
        { name: 'existing_only', label: tr`Only people who already have an account here`, type: 'check', value: d.existing_only, help: tr`Otherwise the first sign-in creates one.` },
        { name: 'mfa', label: tr`Two-factor authentication`, type: 'select', value: d.mfa, options: [{ value: '', label: tr`Wardreeve asks, if it is required here` }, ...(dir ? [] : [{ value: 'claim', label: tr`Accept it if the provider says it asked` }]), { value: 'always', label: tr`The provider always asks` }] },
        { name: 'groups', label: tr`Group mapping (optional)`, type: 'own', parts: true, view: c => <Pairs name={c.name} value={d.groups} from={groups} left={tr`Group at the provider`} right={tr`Group here`} add={tr`Add group`} />, help: tr`Members of the group there are members here, checked at every sign-in.` }],
        advanced: [{ name: 'group_claim', label: dir ? tr`Attribute with the groups` : tr`Claim with the groups`, value: d.group_claim, placeholder: dir ? 'memberOf' : 'groups' },
          { name: 'attributes', label: tr`Attribute mapping`, type: 'own', parts: true, view: c => <Pairs name={c.name} value={d.attributes} left={tr`Attribute here`} right={dir ? tr`Attribute in the directory` : tr`Claim of the provider`} add={tr`Add attribute`} />, help: tr`Such as “department”. Policies can use them.` },
          { name: 'trust_email', label: tr`Treat its addresses in these domains as verified, even if it does not say so`, type: 'check', value: d.trust_email, help: tr`Only for a provider that you run yourself.` },
          !dir && { name: 'hidden', label: tr`Hide the button on the sign-in page`, type: 'check', value: d.hidden, help: tr`People reach it by their address or by a link of an application.` }] },
      { title: tr`Review`, note: tr`Nothing is saved yet.`, body: <Summary offer={offer} name={d.name} s={settingsOf(offer, d, old?.settings)} secret={!!d['f.secret'] || saved} />, form: [
        { name: 'check', label: tr`Connection test`, type: 'own', parts: true, view: c => <><Value name={c.name} value={true} /><Check body={() => body(d)} /></>, help: tr`Wardreeve asks the provider with these settings, without anybody signing in.` },
        { name: 'enabled', label: tr`Enable it now`, type: 'check', value: d.enabled }] },
    ]} />
  </>;
}

const mfa: Record<string, string> = { '': tr`Wardreeve asks, if required`, claim: tr`Accepted if the provider says it asked`, always: tr`The provider always asks` };
function Summary({ offer, name, s, secret, callback, logout, keys }: { offer: Offer; name: string; s: ConnectionInfo['settings']; secret: boolean; callback?: string; logout?: string; keys?: string }) {
  return <Facts list={[[tr`Provider`, <span className="brand-name"><Brand of={offer.key} size={16} />{offer.name}</span>], [tr`Name`, name], !!s.issuer && [tr`Address`, s.issuer], !!s.client_id && [tr`Client ID`, <code>{s.client_id}</code>], !!s.ldap && [tr`Server`, s.ldap.url], !!s.ldap && [tr`Search account`, s.ldap.bind_dn], !!s.ldap && [tr`Search base`, s.ldap.base_dn],
    s.client_auth ? [tr`Key`, keys ? <><Copyable line label={tr`Address of the key`} text={keys} /><p className="small">{tr`Register it at the provider, often called “JWKS URL”. If it takes only a key itself, open the address and copy what it shows.`}</p></> : tr`It is made when you save`] : [s.ldap ? tr`Password` : tr`Secret`, secret ? callback ? tr`Saved, and never shown` : tr`Entered. It is stored encrypted and never shown` : <Tag tone="warn">{tr`Missing`}</Tag>], !!s.secret_expires_on && [tr`Last day of the secret`, <Day of={s.secret_expires_on} />], [tr`Trusted email domains`, s.domains?.length ? <Tags of={s.domains} /> : tr`None: nobody is joined to an existing account`], [tr`First sign-in`, s.existing_only ? tr`Needs an existing account` : tr`Creates an account`], [tr`Two-factor authentication`, mfa[s.mfa ?? '']],
    !!s.groups && Object.keys(s.groups).length > 0 && [tr`Group mapping`, <ul className="bare">{Object.entries(s.groups).map(([a, g]) => <li key={a}>{a} → <Named of={{ type: 'group', id: g }} plain /></li>)}</ul>], !!s.attributes && Object.keys(s.attributes).length > 0 && [tr`Attribute mapping`, <ul className="bare">{Object.entries(s.attributes).map(([a, b]) => <li key={a}>{b} → {a}</li>)}</ul>],
    s.hidden && [tr`Button`, tr`Hidden on the sign-in page`], s.trust_email && [tr`Email addresses`, tr`Treated as verified`], !!callback && [tr`Redirect URI`, <Copyable line label={tr`Redirect URI`} text={callback} />], !!logout && [tr`Back-channel logout URI`, <><Copyable line label={tr`Back-channel logout URI`} text={logout} /><p className="small">{tr`Optional. Register it there too, if the provider has such a field: whoever signs out there, or is signed out, is then signed out here.`}</p></>]]} />;
}

// ------------------------------------------------------------------ one that is connected

function One({ of: c, offer }: { of: ConnectionInfo; offer: Offer }) {
  const write = canAll('tenant:connections.write'), [found, tell] = useState<Trial[] | null>(null), dir = c.kind === 'ldap';
  const check = async () => { const r = await attempt(() => api<Paged<Trial>>('POST', 'connections/check', { id: c.id, slug: c.slug, kind: c.kind, name: c.name, settings: c.settings, enabled: c.enabled })); if (r && r !== true) tell(r.items); };
  const lookup = async () => {
    const r = await ask<Identity>({ title: tr`Look up a person`, text: tr`Shows what the directory says about a person. Their password is not needed.`, submit: tr`Look up`, form: [{ name: 'login', label: tr`Username or email`, required: true }], run: v => api('POST', p`connections/${c.id}/test`, v) });
    if (r) await ask({ title: r.username || tr`Found`, submit: tr`Close`, body: <><Facts list={[[tr`Name`, r.name], [tr`Email`, r.email], [tr`Groups`, r.groups?.length ? <Tags of={r.groups} /> : tr`None`]]} />{Object.keys(r.attributes ?? {}).length > 0 && <Values of={r.attributes} />}<Technical of={{ Subject: r.subject }} /></> });
  };
  return <>
    <Head title={c.name} mark={<Brand of={c.provider} size={32} />} state={<Enabled c={c} />} up={[tr`Identity providers`, 'connections']} lead={offer.description}>{write && <>
      <Button onClick={check}>{tr`Test connection`}</Button><Go to={['connections', c.id, 'edit']}>{tr`Edit`}</Go><Menu label={tr`More actions for the provider`} items={[dir && { name: tr`Look up a person`, icon: 'search', run: lookup }, ...doings(c)]} /></>}</Head>
    {found && <Panel title={tr`Connection test`}><div aria-live="polite"><Trials of={found} /></div></Panel>}
    <Panel title={tr`Settings`}><Summary offer={offer} name={c.name} s={c.settings} secret={c.has_secret} callback={c.callback_url} logout={c.logout_url} keys={c.jwks_uri} /><Technical of={{ Short: c.slug, ID: c.id, Settings: c.settings }} /></Panel>
    <Panel title={tr`Compatibility`}><p><Tried of={offer} /></p>{offer.note && <p className="note">{offer.note}</p>}</Panel>
    {can('tenant:audit.read') && <Panel title={tr`History`}><Events path="audit" query={{ target: 'connection:' + c.id, limit: 10 }} none={tr`Nothing was changed yet.`} /></Panel>}
  </>;
}
