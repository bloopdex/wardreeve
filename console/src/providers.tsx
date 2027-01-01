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

/** How far a provider was tried by this project, in words that promise no more than that. */
const tried: Record<string, [string, 'good' | 'warn' | undefined]> = { tested: ['Tested', 'good'], untested: ['Not verified', 'warn'], generic: ['Standard protocol', undefined], unavailable: ['Not available', undefined] };
const Tried = ({ of }: { of: Offer }) => <Tag tone={tried[of.status]?.[1]}>{tried[of.status]?.[0] ?? of.status}</Tag>;

export function Connections([id, part]: string[]) {
  if (id === 'new' && !part) return <Choose />;
  if (id === 'new') return <Load of={() => Promise.all([get<Catalog>('connections/catalog'), get<Paged<ConnectionInfo>>('connections')])}>{([c, l]) => {
    const offer = c.items.find(o => o.key === part && o.kind);
    return offer ? <Connect offer={offer} callback={c.callback_url} others={l.items} /> : <><Head title="Connect a provider" up={['Identity providers', 'connections']} /><Empty icon="connections" title="This provider cannot be connected" action={<Go to={['connections', 'new']}>All providers</Go>} /></>;
  }}</Load>;
  return id ? <Load of={() => Promise.all([get<Catalog>('connections/catalog'), get<ConnectionInfo>(p`connections/${id}`)])} on={[id]}>{([c, x]) => part === 'edit' ? <Connect offer={offerOf(c, x)} callback={c.callback_url} others={[]} old={x} /> : <One of={x} offer={offerOf(c, x)} />}</Load> : <List />;
}

/** The entry of the catalog a connection was made from. What does not fit its form is edited as the general kind. */
function offerOf(c: Catalog, x: ConnectionInfo): Offer {
  const o = c.items.find(o => o.key === x.provider && o.kind === x.kind);
  return o && partsOf(o, x.settings.issuer ?? '') ? o : c.items.find(o => o.key === x.kind)!;
}
const Enabled = ({ c }: { c: ConnectionInfo }) => c.enabled ? <Tag tone="good">Enabled</Tag> : <Tag>Disabled</Tag>;
/** What one can do with a provider, in its row and on its page. */
function doings(c: ConnectionInfo): Action[] {
  const path = p`connections/${c.id}`, dir = c.kind === 'ldap';
  if (!canAll('tenant:connections.write')) return [];
  return [{ name: dir ? 'New password' : 'New client secret', icon: 'refresh', run: () => askThen({ title: dir ? 'Replace the password' : 'Replace the client secret', submit: 'Replace', done: 'The new one is used from now on.', text: 'It replaces the saved one at once. Create the new one at the provider first, and remove the old one there afterwards.', form: [{ name: 'secret', label: dir ? 'Password of the search account' : 'Client secret', type: 'password', autocomplete: 'new-password', required: true }], run: v => api('PATCH', path, v) }) },
    c.enabled ? { name: 'Disable', icon: 'power', run: async () => { if (await sure('Disable ' + c.name + '?', 'People can no longer sign in through it until you enable it again. Whoever is signed in stays signed in.', 'Disable', () => api('PATCH', path, { enabled: false }), c.name + ' is disabled.')) refresh(); } } : { name: 'Enable', icon: 'power', run: () => act(() => api('PATCH', path, { enabled: true }), c.name + ' is enabled.') },
    { name: 'Remove', icon: 'trash', danger: true, run: async () => { if (await sure('Remove ' + c.name + '?', 'People can no longer sign in through it. Their accounts stay, and whoever has no other way to sign in needs a recovery link.', 'Remove', () => api('DELETE', path), c.name + ' was removed.')) { go('connections'); refresh(); } } }];
}
function List() {
  const write = canAll('tenant:connections.write'), add = write && <Go tone="primary" icon="plus" to={['connections', 'new']}>Connect provider</Go>;
  return <>
    <Head title="Identity providers" lead="Let people sign in with accounts they already have, such as Google, Microsoft or your company directory.">{add}</Head>
    <Load of={() => get<Paged<ConnectionInfo>>('connections')}>{q => <><Table name="Identity providers" rows={q.items} text={c => c.name + ' ' + (c.settings.domains ?? []).join(' ')} called={c => c.name} none={<Empty icon="connections" title="No providers connected" action={add}>People sign in with accounts of this organization. Connect a provider to let them use an account they already have.</Empty>}
      menu={c => [{ name: 'Open', icon: 'arrow', to: at('connections', c.id) }, write && { name: 'Edit', icon: 'edit', to: at('connections', c.id, 'edit') }, ...doings(c)]} cols={[
        ['Provider', c => <Lead mark={<Brand of={c.provider} size={24} />} note={c.kind === 'ldap' ? c.settings.ldap?.url : c.settings.issuer}><Link to={['connections', c.id]}>{c.name}</Link></Lead>, c => c.name], ['Status', c => <Enabled c={c} />, c => +!c.enabled],
        ['Email domains', c => c.settings.domains?.length ? c.settings.domains.join(', ') : <span className="none">Any</span>], ['First sign-in', c => c.settings.existing_only ? 'Needs an existing account' : 'Creates an account']]} />
      {q.items.length > 0 && <p className="small">Someone who already has an account here is joined to it by email address only if the provider has verified the address, speaks for its domain, and the account administers nothing.</p>}</>}</Load>
  </>;
}

const groupsOf: [string, string, (o: Offer) => boolean][] = [['', 'All', () => true], ['social', 'Social', o => ['google', 'github', 'apple', 'gitlab', 'linkedin', 'discord', 'facebook', 'microsoft'].includes(o.key)], ['work', 'Workforce', o => ['entra', 'okta', 'auth0', 'ldap', 'ad', 'google', 'microsoft'].includes(o.key)], ['any', 'Any standard', o => ['oidc', 'saml', 'ldap', 'oauth2'].includes(o.key)]];
function Choose() {
  const [q, look] = useState(''), [only, pick] = useState('');
  return <>
    <Head title="Connect a provider" up={['Identity providers', 'connections']} lead="Choose where people have their accounts. The next steps ask only for what that provider needs." />
    <div className="toolbar"><div className="find-in" role="search"><Icon name="search" /><input type="search" aria-label="Search providers" placeholder="Search providers" value={q} onChange={ev => look(ev.target.value)} /></div><Segments label="Kind of provider" now={only} set={pick} list={groupsOf.map(([k, name]) => [k, name])} /></div>
    <Load of={() => get<Catalog>('connections/catalog')}>{c => { const list = c.items.filter(o => groupsOf.find(g => g[0] === only)![2](o) && (o.name + ' ' + o.description + ' ' + o.key).toLowerCase().includes(q.trim().toLowerCase())); return <>{list.length ? <ul className="offers">{list.filter(o => o.kind).map(o => <li key={o.key}><a href={at('connections', 'new', o.key)}><Brand of={o.key} size={28} /><strong>{o.name}</strong><p>{o.description}</p><Tried of={o} /></a></li>)}</ul> : <Empty icon="search" title="No provider matches">Any provider that speaks OpenID Connect can be connected as “OpenID Connect”.</Empty>}
      {list.some(o => !o.kind) && <Panel title="Not available"><ul className="rows">{list.filter(o => !o.kind).map(o => <li key={o.key}><Brand of={o.key} size={24} /><div><strong>{o.name}</strong><p className="small">{o.note}</p></div></li>)}</ul></Panel>}
      <p className="small">“Tested” means that this project’s own tests run against such software. “Standard protocol” and “Not verified” mean that it follows a general standard or the provider’s documentation, and was not run against the real service: try them with an account of your own before people depend on them.</p></>; }}</Load>
  </>;
}

// ------------------------------------------------------------------ connecting and changing

const input = (f: Offer['fields'][number], value: unknown, keeps: boolean): Field => ({
  name: 'f.' + f.key, label: f.label, placeholder: f.placeholder, value, required: f.required && !(f.goes === 'secret' && keeps), help: f.goes === 'secret' && keeps ? 'It is saved and not shown. Leave this empty to keep it, or enter a new one.' : f.help,
  type: f.type === 'secret' ? 'password' : f.type === 'url' ? 'text' : f.type === 'long' ? 'textarea' : f.type === 'yes' ? 'check' : 'text', autocomplete: f.type === 'secret' ? 'new-password' : 'off', rows: 5,
});

/** The short name, with the address that it makes, which goes to the provider. */
function Slug({ id, name, value, callback, taken }: Common & { value: string; callback: string; taken: string[] }) {
  const [now, set] = useState(value), fine = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(now);
  return <><Value name={name} value={now} problem={!fine ? 'The short name has lower-case letters, digits and “-”.' : taken.includes(now) ? 'There is already a provider with the short name “' + now + '”.' : undefined} />
    <input id={id} value={now} maxLength={40} autoComplete="off" spellCheck={false} onChange={ev => set(ev.target.value.trim().toLowerCase())} aria-describedby={id + 'h'} /><p id={id + 'h'} className="small">{callback ? 'Part of the redirect URI. ' : ''}It cannot be changed later.</p>
    {callback && <><p className="field-title">Redirect URI</p><p className="small">Register it at the provider, exactly as it is here.</p><Copyable label="Redirect URI" text={callback.replace('{slug}', now || '…')} /></>}</>;
}

function Trials({ of }: { of: Trial[] }) {
  return <ul className="checks" aria-label="What the check found">{of.map(t => <li key={t.what} className={t.result === 'ok' ? 'good' : t.result === 'failed' ? 'bad' : 'warn'}><Icon name={t.result === 'ok' ? 'ok' : t.result === 'failed' ? 'no' : 'alert'} /><strong>{t.what}</strong><span>{t.result === 'ok' ? 'Works. ' : t.result === 'failed' ? 'Failed. ' : 'Not certain. '}{t.detail}</span></li>)}</ul>;
}
function Check({ body }: { body: () => unknown }) {
  const [found, tell] = useState<Trial[] | null>(null);
  return <div aria-live="polite"><p><Button icon="refresh" onClick={async () => { tell(null); const r = await attempt(() => api<Paged<Trial>>('POST', 'connections/check', body())); if (r && r !== true) tell(r.items); }}>Test connection</Button></p>
    {found && <><Trials of={found} />{found.some(t => t.result === 'failed') && <p className="warning">People could not sign in like this. Go back and correct it, or save it disabled.</p>}</>}</div>;
}

/** The name inside a sentence: the general entry is called “Another provider”. */
const title = (o: Offer) => o.key === 'oidc' ? 'another provider' : o.name;
function Connect({ offer, callback, others, old }: { offer: Offer; callback: string; others: ConnectionInfo[]; old?: ConnectionInfo }) {
  const s = old?.settings ?? {}, parts = partsOf(offer, s.issuer ?? '') ?? {}, taken = others.map(x => x.slug), dir = offer.kind === 'ldap';
  const first = (n = 1): string => { const x = offer.key + (n > 1 ? n : ''); return taken.includes(x) ? first(n + 1) : x; };
  const start: Record<string, any> = { name: old?.name ?? offer.name, slug: old?.slug ?? first(), enabled: old?.enabled ?? true, scopes: s.scopes ?? offer.scopes, domains: s.domains ?? [], existing_only: s.existing_only, trust_email: s.trust_email, hidden: s.hidden, mfa: s.mfa ?? '', group_claim: s.group_claim, groups: s.groups, attributes: s.attributes };
  for (const f of offer.fields) if (f.goes !== 'secret') start['f.' + f.key] = f.goes === 'issuer' ? parts[f.key] ?? (f.key === 'server' && offer.key === 'gitlab' ? 'gitlab.com' : '') : f.goes === 'ldap' ? ((s.ldap ?? offer.ldap) as Record<string, any> | undefined)?.[f.key] : (s as Record<string, any>)[f.key];
  const body = (d: Record<string, any>) => ({ ...(old && { id: old.id }), slug: d.slug, kind: offer.kind, name: d.name, settings: settingsOf(offer, d, old?.settings), ...(d['f.secret'] && { secret: d['f.secret'] }), enabled: d.enabled });
  const list = (advanced: boolean, d: Record<string, any>) => offer.fields.filter(f => f.advanced === advanced).map(f => input(f, d['f.' + f.key], !!old?.has_secret));
  return <>
    <Head name={old ? 'Edit ' + old.name : 'Connect ' + title(offer)} mark={<Brand of={offer.key} size={32} />} title={old ? 'Edit ' + old.name : 'Connect ' + title(offer)} up={old ? [['Identity providers', 'connections'], [old.name, 'connections', old.id]] : [['Identity providers', 'connections'], ['Connect a provider', 'connections', 'new']]} lead={offer.description} />
    <Wizard start={start} begun={!!old} submit={old ? 'Save changes' : 'Connect provider'} text="What you entered about the provider is not saved." run={async d => {
      const { id, ...b } = body(d) as Record<string, any>;
      const x = old ? await api<ConnectionInfo>('PATCH', p`connections/${old.id}`, { ...b, settings: change(old.settings, b.settings) }, undefined, old) : await api<ConnectionInfo>('POST', 'connections', b);
      toast(old ? 'The provider was changed.' : x.enabled ? 'The provider is connected. Try it now with your own account.' : 'The provider was saved, but is disabled.');
      go('connections', x.id);
      refresh();
    }} steps={d => [
      { title: 'Prepare', note: <>{offer.note} {offer.console && <Out href={offer.console}>Open {offer.name}</Out>}</>, body: <ol className="prepare">{offer.steps.map(x => <li key={x}>{x}</li>)}</ol>, form: [
        { name: 'name', label: dir ? 'Name' : 'Button name', value: d.name, required: true, max: 100, help: dir ? 'People do not see it: they use the ordinary fields for name and password.' : 'People read “Continue with …” on the sign-in page.' },
        !old ? { name: 'slug', label: 'Short name', type: 'own', view: c => <Slug {...c} value={d.slug} taken={taken} callback={dir ? '' : callback} /> } : !dir && { name: 'slug', label: 'Redirect URI', type: 'own', parts: true, view: c => <><Value name={c.name} value={old.slug} /><Copyable label="Redirect URI" text={callback.replace('{slug}', old.slug)} /></> }] },
      { title: 'Credentials', note: dir ? 'How Wardreeve reaches the directory.' : 'What you copied from the provider.', form: list(false, d), advanced: [...list(true, d), offer.kind === 'oidc' && { name: 'scopes', label: 'Requested scopes', type: 'lines', value: d.scopes, help: 'One per line. “openid” has to be among them.' }],
        check: v => { for (const f of offer.fields) if (f.pattern && !new RegExp('^(' + f.pattern + ')$').test(String(v['f.' + f.key]).replace(/^https?:\/\//, '').replace(/\/+$/, ''))) throw wrong('“' + f.label + '” does not look right. ' + f.help); } },
      { title: 'People', note: 'Who may sign in through it, and what they get.', form: [
        { name: 'domains', label: 'Trusted email domains (optional)', type: 'lines', value: d.domains, placeholder: 'example.com', help: 'One per line. A verified address in one of them joins people to the account they already have here. List only domains that belong to you: whoever controls the provider can sign in as these people.' },
        { name: 'existing_only', label: 'Only people who already have an account here', type: 'check', value: d.existing_only, help: 'Otherwise the first sign-in creates one.' },
        { name: 'mfa', label: 'Two-factor authentication', type: 'select', value: d.mfa, options: [{ value: '', label: 'Wardreeve asks, if it is required here' }, ...(dir ? [] : [{ value: 'claim', label: 'Accept it if the provider says it asked' }]), { value: 'always', label: 'The provider always asks' }] },
        { name: 'groups', label: 'Group mapping (optional)', type: 'own', parts: true, view: c => <Pairs name={c.name} value={d.groups} from={groups} left="Group at the provider" right="Group here" add="Add group" />, help: 'Members of the group there are members here, checked at every sign-in.' }],
        advanced: [{ name: 'group_claim', label: dir ? 'Attribute with the groups' : 'Claim with the groups', value: d.group_claim, placeholder: dir ? 'memberOf' : 'groups' },
          { name: 'attributes', label: 'Attribute mapping', type: 'own', parts: true, view: c => <Pairs name={c.name} value={d.attributes} left="Attribute here" right={dir ? 'Attribute in the directory' : 'Claim of the provider'} add="Add attribute" />, help: 'Such as “department”. Policies can use them.' },
          { name: 'trust_email', label: 'Treat its addresses in these domains as verified, even if it does not say so', type: 'check', value: d.trust_email, help: 'Only for a provider that you run yourself.' },
          !dir && { name: 'hidden', label: 'Hide the button on the sign-in page', type: 'check', value: d.hidden, help: 'People reach it by their address or by a link of an application.' }] },
      { title: 'Review', note: 'Nothing is saved yet.', body: <Summary offer={offer} name={d.name} s={settingsOf(offer, d, old?.settings)} secret={!!d['f.secret'] || !!old?.has_secret} />, form: [
        { name: 'check', label: 'Connection test', type: 'own', parts: true, view: c => <><Value name={c.name} value={true} /><Check body={() => body(d)} /></>, help: 'Wardreeve asks the provider with these settings, without anybody signing in.' },
        { name: 'enabled', label: 'Enable it now', type: 'check', value: d.enabled }] },
    ]} />
  </>;
}

const mfa: Record<string, string> = { '': 'Wardreeve asks, if required', claim: 'Accepted if the provider says it asked', always: 'The provider always asks' };
function Summary({ offer, name, s, secret, callback, logout }: { offer: Offer; name: string; s: ConnectionInfo['settings']; secret: boolean; callback?: string; logout?: string }) {
  return <Facts list={[['Provider', <span className="brand-name"><Brand of={offer.key} size={16} />{offer.name}</span>], ['Name', name], !!s.issuer && ['Address', s.issuer], !!s.client_id && ['Client ID', <code>{s.client_id}</code>], !!s.ldap && ['Server', s.ldap.url], !!s.ldap && ['Search account', s.ldap.bind_dn], !!s.ldap && ['Search base', s.ldap.base_dn],
    [s.ldap ? 'Password' : 'Secret', secret ? callback ? 'Saved, and never shown' : 'Entered. It is stored encrypted and never shown' : <Tag tone="warn">Missing</Tag>], ['Trusted email domains', s.domains?.length ? <Tags of={s.domains} /> : 'None: nobody is joined to an existing account'], ['First sign-in', s.existing_only ? 'Needs an existing account' : 'Creates an account'], ['Two-factor authentication', mfa[s.mfa ?? '']],
    !!s.groups && Object.keys(s.groups).length > 0 && ['Group mapping', <ul className="bare">{Object.entries(s.groups).map(([a, g]) => <li key={a}>{a} → <Named of={{ type: 'group', id: g }} plain /></li>)}</ul>], !!s.attributes && Object.keys(s.attributes).length > 0 && ['Attribute mapping', <ul className="bare">{Object.entries(s.attributes).map(([a, b]) => <li key={a}>{b} → {a}</li>)}</ul>],
    s.hidden && ['Button', 'Hidden on the sign-in page'], s.trust_email && ['Email addresses', 'Treated as verified'], !!callback && ['Redirect URI', <Copyable line label="Redirect URI" text={callback} />], !!logout && ['Back-channel logout URI', <><Copyable line label="Back-channel logout URI" text={logout} /><p className="small">Optional. Register it there too, if the provider has such a field: whoever signs out there, or is signed out, is then signed out here.</p></>]]} />;
}

// ------------------------------------------------------------------ one that is connected

function One({ of: c, offer }: { of: ConnectionInfo; offer: Offer }) {
  const write = canAll('tenant:connections.write'), [found, tell] = useState<Trial[] | null>(null), dir = c.kind === 'ldap';
  const check = async () => { const r = await attempt(() => api<Paged<Trial>>('POST', 'connections/check', { id: c.id, slug: c.slug, kind: c.kind, name: c.name, settings: c.settings, enabled: c.enabled })); if (r && r !== true) tell(r.items); };
  const lookup = async () => {
    const r = await ask<Identity>({ title: 'Look up a person', text: 'Shows what the directory says about a person. Their password is not needed.', submit: 'Look up', form: [{ name: 'login', label: 'Username or email', required: true }], run: v => api('POST', p`connections/${c.id}/test`, v) });
    if (r) await ask({ title: r.username || 'Found', submit: 'Close', body: <><Facts list={[['Name', r.name], ['Email', r.email], ['Groups', r.groups?.length ? <Tags of={r.groups} /> : 'None']]} />{Object.keys(r.attributes ?? {}).length > 0 && <Values of={r.attributes} />}<Technical of={{ Subject: r.subject }} /></> });
  };
  return <>
    <Head title={c.name} mark={<Brand of={c.provider} size={32} />} state={<Enabled c={c} />} up={['Identity providers', 'connections']} lead={offer.description}>{write && <>
      <Button onClick={check}>Test connection</Button><Go to={['connections', c.id, 'edit']}>Edit</Go><Menu label="More actions for the provider" items={[dir && { name: 'Look up a person', icon: 'search', run: lookup }, ...doings(c)]} /></>}</Head>
    {found && <Panel title="Connection test"><div aria-live="polite"><Trials of={found} /></div></Panel>}
    <Panel title="Settings"><Summary offer={offer} name={c.name} s={c.settings} secret={c.has_secret} callback={c.callback_url} logout={c.logout_url} /><Technical of={{ Short: c.slug, ID: c.id, Settings: c.settings }} /></Panel>
    <Panel title="Compatibility"><p><Tried of={offer} /></p>{offer.note && <p className="note">{offer.note}</p>}</Panel>
    {can('tenant:audit.read') && <Panel title="History"><Events path="audit" query={{ target: 'connection:' + c.id, limit: 10 }} none="Nothing was changed yet." /></Panel>}
  </>;
}
