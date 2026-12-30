// Identity providers: what can be connected, connecting it step by step, and what is connected.
import { useState } from 'react';
import { api, at, canAll, change, can, get, go, p, partsOf, refresh, settingsOf, wrong, type Paged } from './lib';
import type { Catalog, ConnectionInfo, Identity, Offer, Trial } from './types';
import { Events } from './account';
import { Brand } from './brands';
import { Icon } from './icons';
import { Named, Values } from './names';
import { Pairs, Value, groups, type Common } from './select';
import { Button, Copyable, Empty, Facts, Head, Link, Load, Out, Panel, Table, Tag, Tags, Technical, Wizard, act, ask, askThen, attempt, sure, toast, type Field } from './ui';

/** How far a provider was tried by this project, in words that promise no more than that. */
const tried: Record<string, [string, 'good' | 'warn' | undefined]> = { tested: ['Tested', 'good'], untested: ['Not tried with the real service', 'warn'], generic: ['Over a general standard', undefined], unavailable: ['Not available', undefined] };
const Tried = ({ of }: { of: Offer }) => <Tag tone={tried[of.status]?.[1]}>{tried[of.status]?.[0] ?? of.status}</Tag>;

export function Connections([id, part]: string[]) {
  if (id === 'new' && !part) return <Choose />;
  if (id === 'new') return <Load of={() => Promise.all([get<Catalog>('connections/catalog'), get<Paged<ConnectionInfo>>('connections')])}>{([c, l]) => {
    const offer = c.items.find(o => o.key === part && o.kind);
    return offer ? <Connect offer={offer} callback={c.callback_url} others={l.items} /> : <><Head title="New provider" up={['Identity providers', 'connections']} /><Empty action={<a className="button" href={at('connections', 'new')}>See what there is</a>}>This provider cannot be connected.</Empty></>;
  }}</Load>;
  return id ? <Load of={() => Promise.all([get<Catalog>('connections/catalog'), get<ConnectionInfo>(p`connections/${id}`)])} on={[id]}>{([c, x]) => part === 'edit' ? <Connect offer={offerOf(c, x)} callback={c.callback_url} others={[]} old={x} /> : <One of={x} offer={offerOf(c, x)} />}</Load> : <List />;
}

/** The entry of the catalog a connection was made from. What does not fit its form is edited as the general kind. */
function offerOf(c: Catalog, x: ConnectionInfo): Offer {
  const o = c.items.find(o => o.key === x.provider && o.kind === x.kind);
  return o && partsOf(o, x.settings.issuer ?? '') ? o : c.items.find(o => o.key === x.kind)!;
}
function List() {
  const write = canAll('tenant:connections.write');
  return <>
    <Head title="Identity providers" lead="People can sign in with accounts they have elsewhere. An existing account is joined by its email address only if the provider has confirmed the address, speaks for its domain, and the account administers nothing.">{write && <a className="button primary" href={at('connections', 'new')}>Add a provider</a>}</Head>
    <Load of={() => get<Paged<ConnectionInfo>>('connections')}>{q => <Table name="Identity providers" rows={q.items} text={c => c.name + ' ' + (c.settings.domains ?? []).join(' ')} none="There are none. People sign in with accounts of this organization." cols={[
      ['Provider', c => <span className="brand-name"><Brand of={c.provider} /><Link to={['connections', c.id]}>{c.name}</Link></span>, c => c.name], ['State', c => c.enabled ? <Tag tone="good">on</Tag> : <Tag>off</Tag>, c => +!c.enabled],
      ['For addresses in', c => c.settings.domains?.length ? <Tags of={c.settings.domains} /> : <span className="small">any</span>], ['New people', c => c.settings.existing_only ? 'only with an account here' : 'get an account'],
      ['', c => write && <Link to={['connections', c.id, 'edit']}>Edit</Link>]]} />}</Load>
  </>;
}

function Choose() {
  return <>
    <Head title="Add a provider" up={['Identity providers', 'connections']} lead="Choose where people have their accounts. The next steps ask only for what that provider needs." />
    <Load of={() => get<Catalog>('connections/catalog')}>{c => <><ul className="offers">{c.items.map(o => <li key={o.key}>{o.kind
      ? <a href={at('connections', 'new', o.key)}><Brand of={o.key} size={28} /><strong>{o.name}</strong><p>{o.description}</p><Tried of={o} /></a>
      : <div className="off"><Brand of={o.key} size={28} /><strong>{o.name}</strong><p>{o.note}</p><Tried of={o} /></div>}</li>)}</ul>
      <p className="small">“Tested” means that this project’s own tests run against such software. The others are made after the provider’s documentation or a general standard: try them with an account of your own before people depend on them.</p></>}</Load>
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
    <input id={id} value={now} maxLength={40} autoComplete="off" spellCheck={false} onChange={ev => set(ev.target.value.trim().toLowerCase())} aria-describedby={id + 'h'} /><p id={id + 'h'} className="small">{callback ? 'Part of the redirect address. ' : ''}It cannot be changed later.</p>
    {callback && <><p className="field-title">Redirect address</p><p className="small">The provider sends people back to it. Enter it there exactly as it stands here.</p><Copyable label="Redirect address" text={callback.replace('{slug}', now || '…')} /></>}</>;
}

function Trials({ of }: { of: Trial[] }) {
  return <ul className="checks" aria-label="What the check found">{of.map(t => <li key={t.what} className={t.result === 'ok' ? 'good' : t.result === 'failed' ? 'bad' : 'warn'}><Icon name={t.result === 'ok' ? 'ok' : t.result === 'failed' ? 'no' : 'alert'} /><strong>{t.what}</strong><span>{t.result === 'ok' ? 'Works. ' : t.result === 'failed' ? 'Does not work. ' : 'Cannot be told. '}{t.detail}</span></li>)}</ul>;
}
function Check({ body }: { body: () => unknown }) {
  const [found, tell] = useState<Trial[] | null>(null);
  return <div aria-live="polite"><p><Button onClick={async () => { tell(null); const r = await attempt(() => api<Paged<Trial>>('POST', 'connections/check', body())); if (r && r !== true) tell(r.items); }}>Check the connection</Button></p>
    {found && <><Trials of={found} />{found.some(t => t.result === 'failed') && <p className="warning">People could not sign in like this. Go back and correct it, or save it switched off.</p>}</>}</div>;
}

function Connect({ offer, callback, others, old }: { offer: Offer; callback: string; others: ConnectionInfo[]; old?: ConnectionInfo }) {
  const s = old?.settings ?? {}, parts = partsOf(offer, s.issuer ?? '') ?? {}, taken = others.map(x => x.slug), dir = offer.kind === 'ldap';
  const first = (n = 1): string => { const x = offer.key + (n > 1 ? n : ''); return taken.includes(x) ? first(n + 1) : x; };
  const start: Record<string, any> = { name: old?.name ?? offer.name, slug: old?.slug ?? first(), enabled: old?.enabled ?? true, scopes: s.scopes ?? offer.scopes, domains: s.domains ?? [], existing_only: s.existing_only, trust_email: s.trust_email, hidden: s.hidden, mfa: s.mfa ?? '', group_claim: s.group_claim, groups: s.groups, attributes: s.attributes };
  for (const f of offer.fields) if (f.goes !== 'secret') start['f.' + f.key] = f.goes === 'issuer' ? parts[f.key] ?? (f.key === 'server' && offer.key === 'gitlab' ? 'gitlab.com' : '') : f.goes === 'ldap' ? ((s.ldap ?? offer.ldap) as Record<string, any> | undefined)?.[f.key] : (s as Record<string, any>)[f.key];
  const body = (d: Record<string, any>) => ({ ...(old && { id: old.id }), slug: d.slug, kind: offer.kind, name: d.name, settings: settingsOf(offer, d, old?.settings), ...(d['f.secret'] && { secret: d['f.secret'] }), enabled: d.enabled });
  const list = (advanced: boolean, d: Record<string, any>) => offer.fields.filter(f => f.advanced === advanced).map(f => input(f, d['f.' + f.key], !!old?.has_secret));
  return <>
    <Head name={old ? 'Edit ' + old.name : 'Connect ' + offer.name} title={<span className="brand-name"><Brand of={offer.key} size={28} />{old ? 'Edit ' + old.name : 'Connect ' + offer.name}</span>} up={old ? [['Identity providers', 'connections'], [old.name, 'connections', old.id]] : [['Identity providers', 'connections'], ['Add a provider', 'connections', 'new']]} lead={offer.description} />
    <Wizard start={start} begun={!!old} submit={old ? 'Save the changes' : 'Connect it'} text="What you entered about the provider is not saved." run={async d => {
      const { id, ...b } = body(d) as Record<string, any>;
      const x = old ? await api<ConnectionInfo>('PATCH', p`connections/${old.id}`, { ...b, settings: change(old.settings, b.settings) }) : await api<ConnectionInfo>('POST', 'connections', b);
      toast(old ? 'The provider is changed.' : x.enabled ? 'The provider is connected. Try it now with your own account.' : 'The provider is saved, and switched off.');
      go('connections', x.id);
      refresh();
    }} steps={d => [
      { title: 'Prepare', note: <>{offer.note} {offer.console && <Out href={offer.console}>Open {offer.name}</Out>}</>, body: <ol className="todo">{offer.steps.map(x => <li key={x}>{x}</li>)}</ol>, form: [
        { name: 'name', label: dir ? 'Name' : 'Name on the button', value: d.name, required: true, max: 100, help: dir ? 'People do not see it: they use the ordinary fields for name and password.' : 'People read “Continue with …” on the sign-in page.' },
        !old ? { name: 'slug', label: 'Short name', type: 'own', view: c => <Slug {...c} value={d.slug} taken={taken} callback={dir ? '' : callback} /> } : !dir && { name: 'slug', label: 'Redirect address', type: 'own', parts: true, view: c => <><Value name={c.name} value={old.slug} /><Copyable label="Redirect address" text={callback.replace('{slug}', old.slug)} /></> }] },
      { title: 'Connection', note: dir ? 'How Wardreeve reaches the directory.' : 'What you copied from the provider.', form: list(false, d), advanced: [...list(true, d), offer.kind === 'oidc' && { name: 'scopes', label: 'Scopes to ask for', type: 'lines', value: d.scopes, help: 'One per line. “openid” has to be among them.' }],
        check: v => { for (const f of offer.fields) if (f.pattern && !new RegExp('^(' + f.pattern + ')$').test(String(v['f.' + f.key]).replace(/^https?:\/\//, '').replace(/\/+$/, ''))) throw wrong('“' + f.label + '” does not look right. ' + f.help); } },
      { title: 'People', note: 'Whom you let in through it, and what they get.', form: [
        { name: 'domains', label: 'Email domains that it speaks for (optional)', type: 'lines', value: d.domains, placeholder: 'example.com', help: 'One per line. Only for these does a confirmed address join somebody to the account they already have here. Name only domains that belong to you: whoever controls the provider can sign in as these people.' },
        { name: 'existing_only', label: 'Only people who already have an account here', type: 'check', value: d.existing_only, help: 'Otherwise an account is made when somebody signs in for the first time.' },
        { name: 'mfa', label: 'Second factor', type: 'select', value: d.mfa, options: [{ value: '', label: 'Wardreeve asks for it, if it is required here' }, ...(dir ? [] : [{ value: 'claim', label: 'Enough if the provider says it asked for one' }]), { value: 'always', label: 'The provider always asks for one' }] },
        { name: 'groups', label: 'Groups to take over (optional)', type: 'own', parts: true, view: c => <Pairs name={c.name} value={d.groups} from={groups} left="Group at the provider" right="Group here" add="Add a group" />, help: 'Whoever is in the group there is in the group here, checked at every sign-in.' }],
        advanced: [{ name: 'group_claim', label: dir ? 'Attribute with the groups' : 'Claim with the groups', value: d.group_claim, placeholder: dir ? 'memberOf' : 'groups' },
          { name: 'attributes', label: 'Facts to take over', type: 'own', parts: true, view: c => <Pairs name={c.name} value={d.attributes} left="Attribute here" right={dir ? 'Attribute in the directory' : 'Claim of the provider'} add="Add a fact" />, help: 'Such as “department”. Policies can use them.' },
          { name: 'trust_email', label: 'Take its addresses in these domains as confirmed, even if it does not say so', type: 'check', value: d.trust_email, help: 'Only for a provider that you run yourself.' },
          !dir && { name: 'hidden', label: 'No button on the sign-in page', type: 'check', value: d.hidden, help: 'People reach it by their address or by a link of an application.' }] },
      { title: 'Check and save', note: 'Nothing is saved yet.', body: <Summary offer={offer} name={d.name} s={settingsOf(offer, d, old?.settings)} secret={!!d['f.secret'] || !!old?.has_secret} />, form: [
        { name: 'check', label: 'Try it', type: 'own', parts: true, view: c => <><Value name={c.name} value={true} /><Check body={() => body(d)} /></>, help: 'Wardreeve asks the provider with these settings, without anybody signing in.' },
        { name: 'enabled', label: 'People can use it at once', type: 'check', value: d.enabled }] },
    ]} />
  </>;
}

const mfa: Record<string, string> = { '': 'Wardreeve asks for it, if required', claim: 'taken over, if the provider says it asked', always: 'the provider always asks' };
function Summary({ offer, name, s, secret, callback }: { offer: Offer; name: string; s: ConnectionInfo['settings']; secret: boolean; callback?: string }) {
  return <Facts list={[['Provider', <span className="brand-name"><Brand of={offer.key} size={16} />{offer.name}</span>], ['Name', name], !!s.issuer && ['Address', s.issuer], !!s.client_id && ['Client ID', <code>{s.client_id}</code>], !!s.ldap && ['Server', s.ldap.url], !!s.ldap && ['Search account', s.ldap.bind_dn], !!s.ldap && ['Where people are', s.ldap.base_dn],
    [s.ldap ? 'Password' : 'Secret', secret ? 'given, and never shown' : <Tag tone="warn">missing</Tag>], ['Speaks for', s.domains?.length ? <Tags of={s.domains} /> : 'no domain: it joins nobody to an existing account'], ['New people', s.existing_only ? 'only with an account here' : 'get an account at the first sign-in'], ['Second factor', mfa[s.mfa ?? '']],
    !!s.groups && Object.keys(s.groups).length > 0 && ['Groups', <ul>{Object.entries(s.groups).map(([a, g]) => <li key={a}>{a} → <Named of={{ type: 'group', id: g }} plain /></li>)}</ul>], !!s.attributes && Object.keys(s.attributes).length > 0 && ['Facts', <ul>{Object.entries(s.attributes).map(([a, b]) => <li key={a}>{b} → {a}</li>)}</ul>],
    s.hidden && ['Button', 'not on the sign-in page'], s.trust_email && ['Addresses', 'taken as confirmed'], !!callback && ['Redirect address', <Copyable label="Redirect address" text={callback} />]]} />;
}

// ------------------------------------------------------------------ one that is connected

function One({ of: c, offer }: { of: ConnectionInfo; offer: Offer }) {
  const write = canAll('tenant:connections.write'), [found, tell] = useState<Trial[] | null>(null), dir = c.kind === 'ldap';
  const check = async () => { const r = await attempt(() => api<Paged<Trial>>('POST', 'connections/check', { id: c.id, slug: c.slug, kind: c.kind, name: c.name, settings: c.settings, enabled: c.enabled })); if (r && r !== true) tell(r.items); };
  const lookup = async () => {
    const r = await ask<Identity>({ title: 'Look somebody up', text: 'This shows what the directory says about a person. Their password is not needed.', submit: 'Look up', form: [{ name: 'login', label: 'Username or email', required: true }], run: v => api('POST', p`connections/${c.id}/test`, v) });
    if (r) await ask({ title: r.username || 'Found', submit: 'Close', body: <><Facts list={[['Name', r.name], ['Email', r.email], ['Groups', r.groups?.length ? <Tags of={r.groups} /> : 'none']]} />{Object.keys(r.attributes ?? {}).length > 0 && <Values of={r.attributes} />}<Technical of={{ Subject: r.subject }} /></> });
  };
  const toggle = () => c.enabled ? sure('Switch ' + c.name + ' off?', 'People can no longer sign in through it until you switch it on again. Whoever is signed in stays signed in.', 'Switch off', () => api('PATCH', p`connections/${c.id}`, { enabled: false }), c.name + ' is switched off.').then(x => { if (x) refresh(); }) : act(() => api('PATCH', p`connections/${c.id}`, { enabled: true }), c.name + ' is switched on.');
  const renew = () => askThen({ title: dir ? 'New password' : 'New client secret', submit: 'Replace it', done: 'The new one is used from now on.', text: 'It replaces the saved one at once. Make the new one at the provider first, and remove the old one there afterwards.', form: [{ name: 'secret', label: dir ? 'Password of the search account' : 'Client secret', type: 'password', autocomplete: 'new-password', required: true }], run: v => api('PATCH', p`connections/${c.id}`, v) });
  const remove = async () => { if (await sure('Remove ' + c.name + '?', 'People can no longer sign in through it. Their accounts stay, and whoever has no other way to sign in needs a recovery link.', 'Remove', () => api('DELETE', p`connections/${c.id}`), c.name + ' is removed.')) go('connections'); };
  return <>
    <Head name={c.name} title={<span className="brand-name"><Brand of={c.provider} size={28} />{c.name} {c.enabled ? <Tag tone="good">on</Tag> : <Tag>off</Tag>}</span>} up={['Identity providers', 'connections']} lead={offer.description}>{write && <>
      <a className="button primary" href={at('connections', c.id, 'edit')}>Edit</a><Button onClick={check}>Check</Button>{dir && <Button onClick={lookup}>Look somebody up</Button>}<Button onClick={toggle}>{c.enabled ? 'Switch off' : 'Switch on'}</Button><Button tone="danger" onClick={remove}>Remove</Button></>}</Head>
    {found && <Panel title="Check"><Trials of={found} /></Panel>}
    <Panel title="Settings" actions={write && <Button onClick={renew}>{dir ? 'New password' : 'New secret'}</Button>}><Summary offer={offer} name={c.name} s={c.settings} secret={c.has_secret} callback={c.callback_url} /><Technical of={{ Short: c.slug, ID: c.id, Settings: c.settings }} /></Panel>
    <Panel title="How well this is tried"><p><Tried of={offer} /> {offer.note}</p></Panel>
    {can('tenant:audit.read') && <Panel title="History"><Events path="audit" query={{ target: 'connection:' + c.id, limit: 10 }} none="Nothing yet." /></Panel>}
  </>;
}
