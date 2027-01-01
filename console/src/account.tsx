// What people do with their own account.
import { useEffect, useState, type ReactNode } from 'react';
import { ask as passkey, known, reason } from '../../internal/web/static/passkey.js';
import { api, base, can, download, get, kindWord, me, p, plain, refresh, useData, words, wrong, type Paged } from './lib';
import { Brand } from './brands';
import { Events, device } from './events';
import { Icon, type IconName } from './icons';
import { ID, Named, Party, RoleName, Thing, refOf, ways } from './names';
import { Value, type Common } from './select';
import type { APIToken, Consented, Delegation, Link as Account, MyDelegations, OwnObject, PasskeyStart, Places, Provider, Request, Role, Session, TOTPStart, User } from './types';
import { Ago, Avatar, Button, Empty, Facts, Lead, Load, Panel, Setting, State, Table, Tag, Tags, Wait, When, act, ask, askThen, attempt, many, reveal, stepUp, sure, sureThen, toast, type Field } from './ui';

const keep = async (codes?: string[]) => { if (codes?.length) await reveal('Keep your recovery codes', 'Each of these codes signs you in once if you lose your device. Print them or keep them in a safe place.', codes); };

export const Confirmed = ({ u }: { u: User }) => u.email_verified ? <Tag tone="good">Verified</Tag> : <Tag tone="warn">Not verified</Tag>;

function Profile() {
  const u = me().user, next = me().pending_email;
  const name = () => askThen({ title: 'Your name', form: [{ name: 'name', label: 'Name', value: u.name, max: 200, autocomplete: 'name' }], run: v => api('PATCH', 'me', v) });
  const email = () => askThen({
    title: 'Your email address', text: 'A link goes to the new address. Once you open it, the address is changed; until then the old one stays.', done: 'Now open the link in the mail to the new address.',
    form: [{ name: 'email', label: 'Email', type: 'email', value: u.email, required: true, autocomplete: 'email' }], run: v => api('PUT', 'me/email', v),
  });
  const leave = async () => { if (await sure('Delete your account?', 'You lose access to everything that you use it for. Nobody can bring it back.', 'Delete my account', () => api('DELETE', 'me'))) location.href = base + '/login'; };
  return <div className="settings">
    <Setting title="Name" note="Shown to colleagues and to applications you sign in to."><Lead mark={<Avatar name={u.name || u.username} big />} note={u.username}>{u.name || 'No name yet'}</Lead><p className="below-it"><Button onClick={name}>Change name</Button></p></Setting>
    <Setting title="Email" note="Used for sign-in links, codes and security notices.">{u.email ? <p>{u.email} <Confirmed u={u} /></p> : <p className="none">No email address</p>}{next && <p className="small">Waiting for you to open the link that was sent to {next}.</p>}<div className="row"><Button onClick={email}>{u.email ? 'Change email' : 'Add an email address'}</Button>{(next || u.email && !u.email_verified) && <Button onClick={() => attempt(() => api('POST', 'me/email/verify'), 'A verification link is on its way.')}>Send the link again</Button>}</div></Setting>
    <Setting title="Organization"><Facts list={[['Organization', me().tenant.name], !!u.phone && ['Phone', u.phone]]} /></Setting>
    <Setting title="Your data" note="Everything that is kept about you, as one JSON file."><Button icon="download" onClick={() => attempt(() => download('me/export', 'my-data.json'), 'Your data was saved.')}>Download my data</Button></Setting>
    {me().self_delete && <Setting title="Delete account" note="Your account, your access and your personal data are erased for good."><Button tone="danger" onClick={leave}>Delete my account</Button></Setting>}
  </div>;
}

async function addPasskey() {
  const start = await attempt(() => api<PasskeyStart>('POST', 'me/passkeys/options'));
  if (!start || start === true) return;
  let response: unknown;
  try { response = await passkey('create', start.options); } catch (e) { toast(reason(e), true); return; }
  const got = await ask({
    title: 'Name this passkey', form: [{ name: 'name', label: 'Name', value: 'My device', help: 'So that you recognize it later, such as “Phone” or “Key on my keyring”.', max: 60 }],
    run: v => api('POST', 'me/passkeys', { ceremony: start.ceremony, response, name: v.name }),
  });
  if (got) { await keep(got.recovery_codes); refresh(); }
}

async function addApp() {
  const s = await attempt(() => api<TOTPStart>('POST', 'me/totp'));
  if (!s || s === true) return;
  const got = await ask({
    title: 'Add an authenticator app', submit: 'Confirm', run: v => api('POST', 'me/totp/confirm', v),
    body: <><ol><li>Scan this code with an authenticator app.</li><li>Enter the six digits it shows.</li></ol>
      {s.qr && <img className="qr" src={s.qr} alt="Code to scan. The key below it says the same." />}<p className="small">Or type this key into the app: <code className="key">{s.key}</code></p></>,
    form: [{ name: 'code', label: 'Six digits from the app', required: true, autocomplete: 'one-time-code' }, { name: 'name', label: 'Name', value: 'Authenticator app', max: 60 }],
  });
  if (got) { await keep(got.recovery_codes); refresh(); }
}

const connect = (x: Provider, strong: boolean) => attempt(async () => {
  const r = await fetch(base + '/login/link/' + encodeURIComponent(x.slug), { method: 'POST' }), v = await r.json();
  if (r.ok) location.href = v.location;
  else if (v.code === 'step_up_required') await stepUp({ message: v.detail, required: strong ? [1] : [] });
  else throw wrong(v.detail);
});

/** An account as passkeys name it: the bytes of its ID. */
const handle = (id: string) => btoa(String.fromCharCode(...id.replaceAll('-', '').match(/../g)!.map(x => parseInt(x, 16)))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');

function SignIn() {
  const f = me().factors!, q = useData(() => Promise.all([get<Paged<Account>>('me/identities'), get<Paged<Provider>>('me/connections')]));
  const { user: u, passkey_domain: domain } = me(), mine = f.passkeys.map(x => x.id);
  useEffect(() => { known(domain, handle(u.id), mine, u.username, u.name || u.username); }, [domain, u.id, u.username, u.name, mine.join()]);
  if (!q.data) return <Wait on={q} />;
  const [{ items: ids }, { items: providers }] = q.data, others = providers.filter(x => !ids.some(i => i.connection_id === x.id));
  const password = () => askThen({
    title: 'New password', text: 'At least ' + me().min_password + ' characters. All your other sessions end.',
    form: [{ name: 'password', label: 'New password', type: 'password', required: true, autocomplete: 'new-password' }], run: v => api('PUT', 'me/password', v),
  });
  const codes = async () => {
    const v = await sure('Make new recovery codes?', 'The old ones stop working.', 'Make new codes', () => api('POST', 'me/recovery-codes'));
    if (v) { await keep(v.recovery_codes); refresh(); }
  };
  return <div className="settings">
    <Setting title="Passkeys" note="Sign in with your fingerprint, face, screen lock or a security key. Passkeys cannot be stolen by a fake page.">
      {f.passkeys.length > 0 ? <ul className="rows">{f.passkeys.map(x => <li key={x.id}><Icon name="keys" /><Lead note={<>{x.synced ? 'Synced between your devices' : 'Stored on one device'} · {x.last_used_at ? <>used <Ago at={x.last_used_at} /></> : 'never used'}</>}>{x.name}</Lead>
        <Button tone="danger" label={'Remove ' + x.name} icon="trash" onClick={() => sureThen('Remove this passkey?', 'You can no longer sign in with “' + x.name + '”.', 'Remove', () => api('DELETE', p`me/passkeys/${x.id}`), 'The passkey was removed.')} /></li>)}</ul> : <p className="none">You have no passkey yet.</p>}
      {'PublicKeyCredential' in window ? <p className="below-it"><Button icon="plus" tone={f.passkeys.length ? undefined : 'primary'} onClick={addPasskey}>Add a passkey</Button></p> : <p className="small">This browser cannot create passkeys.</p>}</Setting>
    <Setting title="Password" note={f.password && f.passkeys.length > 0 ? 'Your passkeys already sign you in, so you can remove it.' : undefined}>
      <p>{f.password ? <>Last changed <Ago at={f.password_changed_at} /></> : <span className="none">You have no password.</span>}</p>
      <div className="row"><Button onClick={password}>{f.password ? 'Change password' : 'Set a password'}</Button>
        {f.password && f.passkeys.length > 0 && <Button tone="danger" onClick={() => sureThen('Remove your password?', 'Afterwards only your passkeys sign you in.', 'Remove', () => api('DELETE', 'me/password'), 'Your password was removed.')}>Remove password</Button>}</div></Setting>
    <Setting title="Authenticator app" note="A second step after your password: six digits from an app on your phone.">
      {f.totps.length > 0 ? <ul className="rows">{f.totps.map(x => <li key={x.id}><Icon name="clock" /><Lead note={<>Added <When at={x.created_at} /></>}>{x.name}</Lead>
        <Button tone="danger" label={'Remove ' + x.name} icon="trash" onClick={() => sureThen('Remove this app?', 'Its codes no longer work.', 'Remove', () => api('DELETE', p`me/totp/${x.id}`), 'The app was removed.')} /></li>)}</ul> : <p className="none">No app is set up.</p>}
      <p className="below-it"><Button icon="plus" onClick={addApp}>Add an app</Button></p></Setting>
    <Setting title="Recovery codes" note="Each signs you in once if you lose your devices.">
      <p>{f.recovery_codes_left ? many(f.recovery_codes_left, 'code') + ' left.' : 'You have no codes. They are your way back if you lose your devices.'}</p><Button onClick={codes}>Make new codes</Button></Setting>
    {ids.length + others.length > 0 && <Setting title="Connected accounts" note="Sign in through another provider.">
      {ids.length > 0 && <ul className="rows">{ids.map(x => <li key={x.connection_id}><Icon name="connections" /><Lead note={<>Connected <When at={x.created_at} />{x.last_login_at && <> · used <Ago at={x.last_login_at} /></>}<ID of={x.subject} /></>}>{x.connection}</Lead>
        <Button tone="danger" onClick={() => sureThen('Disconnect this account?', 'You can no longer sign in through ' + x.connection + '.', 'Disconnect', () => api('DELETE', p`me/identities/${x.connection_id}`))}>Disconnect</Button></li>)}</ul>}
      {others.length > 0 && <div className="row below-it">{others.map(x => <Button key={x.id} onClick={() => connect(x, f.passkeys.length + f.totps.length > 0)}><Brand of={x.provider} size={16} />{'Connect ' + x.name}</Button>)}</div>}</Setting>}
  </div>;
}

/** How somebody signed in. That there were two factors, or that they were present, is said elsewhere. */
export const Methods = ({ of }: { of: string[] }) => <>{of.filter(m => m !== 'mfa' && m !== 'user').map(m => ways[m] ?? words(m)).join(' + ')}</>;

export const Device = ({ of: s }: { of: Session }) => <>{device(s.user_agent)}{s.id === me().session?.id && <> <Tag>This device</Tag></>}</>;

/** Sessions of someone. end(id) ends one. */
export const Sessions = ({ list, end }: { list: Session[]; end: (id: string) => Promise<unknown> }) => <Table name="Sessions" rows={list} none={<Empty icon="sessions" title="No active sessions">A session starts with every sign-in.</Empty>} cols={[
  ['Device', s => <Lead note={s.ip}><Device of={s} /></Lead>], ['Signed in with', s => <Methods of={s.amr} />], ['Signed in', s => <When at={s.auth_time} />], ['Last active', s => <Ago at={s.last_seen_at} />],
  ['', s => <Button onClick={() => act(() => end(s.id), 'The session has ended.')}>End</Button>]]} />;

const MySessions = () => <Load of={() => get<Paged<Session>>('me/sessions')}>{r => <>
  <Sessions list={r.items} end={id => api('DELETE', p`me/sessions/${id}`)} />
  {r.items.length > 1 && <Button tone="danger" onClick={() => sureThen('End all other sessions?', 'Every other browser and every application is signed out.', 'End all others', () => api('DELETE', 'me/sessions'), 'All other sessions have ended.')}>End all other sessions</Button>}</>}</Load>;

/** Where a role or relationship comes from, besides somebody's hand. */
export function Source({ of }: { of?: string }) {
  const r = of ? refOf(of) : undefined;
  if (!of) return <>Direct</>;
  if (r?.type === 'connection') return <><Named of={r} plain /></>;
  if (r?.type === 'request') return <>Approved request<ID of={r.id} /></>;
  return <>{of === 'scim' ? 'Your directory (SCIM)' : plain(words(of))}</>;
}

export const Requests = ({ list, actions, none }: { list: Request[]; actions: (r: Request) => ReactNode; none: ReactNode }) => <Table name="Requests" rows={list} none={none} cols={[
  ['Requested by', r => <Lead mark={<Avatar name={r.requester} />}>{r.requester}<ID of={r.requester_id} /></Lead>],
  ['Access', r => { const on = <Thing of={{ type: r.object_type, id: r.object_id }} />; return <Lead note={r.kind === 'operation' ? <>on {on}</> : <>{on}{r.minutes ? ' · ' + duration(r.minutes) : ''}</>}>{r.kind === 'operation' ? plain(r.action ?? '') : <RoleName of={r.role ?? ''} />}{r.kind === 'emergency' && <> <Tag tone="bad">Emergency</Tag></>}</Lead>; }],
  ['Reason', r => r.reason], ['Status', r => <Lead note={r.state === 'pending' ? r.approvals + ' of ' + many(r.needed, 'approval') : r.expires_at && <>until <When at={r.expires_at} /></>}><State of={r.state} /></Lead>], ['', r => <div className="row">{actions(r)}</div>]]} />;

const duration = (min: number) => min % 1440 === 0 ? min / 1440 + (min === 1440 ? ' day' : ' days') : min % 60 === 0 ? min / 60 + (min === 60 ? ' hour' : ' hours') : min + ' minutes';

export const Delegations = ({ list, end, mine }: { list: Delegation[]; end: (d: Delegation) => Promise<unknown>; mine: (d: Delegation) => boolean }) => <Table name="Delegations" rows={list} none="Nobody has delegated anything." cols={[
  ['From', d => <Party of={'user:' + d.delegator_id} />], ['To', d => d.delegatee_id ? <Party of={'user:' + d.delegatee_id} /> : 'Whoever holds the token'], ['May', d => <Tags of={d.actions.map(plain)} />], ['On', d => <Thing of={{ type: d.object_type, id: d.object_id }} />], ['Until', d => <When at={d.expires_at} />],
  ['', d => d.revoked_at ? <Tag>Ended</Tag> : mine(d) && <Button onClick={() => act(() => end(d), 'The delegation has ended.')}>End</Button>]]} />;

/** What one may do with something of one's own, chosen by name: an object, then actions on it. */
function OwnThing({ name, of }: { name: string; of: OwnObject[] }) {
  const types = [...new Set(of.map(o => o.type))], [n, choose] = useState('0'), [acts, act] = useState<string[]>([]);
  const all = n.startsWith('*') ? n.slice(1) : undefined, o = all ? { type: all, id: '*', actions: [...new Set(of.filter(x => x.type === all).flatMap(x => x.actions))].sort() } : of[Number(n)]!;
  return <><Value name={name} value={{ object_type: o.type, object_id: o.id, actions: acts.filter(a => o.actions.includes(a)) }} problem={acts.some(a => o.actions.includes(a)) ? undefined : 'Choose at least one thing that they may do.'} />
    <label htmlFor={name + 'o'}>Which</label><select id={name + 'o'} value={n} onChange={ev => choose(ev.target.value)}>{types.map(t => <optgroup key={t} label={plain(kindWord(t)) + 's'}>{of.map((x, i) => x.type === t && <option key={i} value={i}>{x.name || plain(kindWord(t)) + ' ' + (x.id.length > 24 ? '…' + x.id.slice(-4) : x.id)}</option>)}<option value={'*' + t}>{'Every ' + kindWord(t) + ' that you can use'}</option></optgroup>)}</select>
    <p className="field-title">They may</p>{o.actions.map(a => <label key={a} className="check"><input type="checkbox" checked={acts.includes(a)} onChange={ev => act(ev.target.checked ? [...acts, a] : acts.filter(x => x !== a))} /><span>{plain(a)}</span></label>)}</>;
}

/** ask names a role, and perhaps the type and ID of a place: an application or a colleague can send such a link. */
function Access({ ask: [verb, wantedRole, type, id] = [] }: { ask?: string[] }) {
  const q = useData(() => Promise.all([get<Paged<Role>>('me/roles'), get<Paged<Request>>('me/requests'), get<MyDelegations>('me/delegations'), get<Places>('me/places')]));
  if (!q.data) return <Wait on={q} />;
  const [roles, requests, delegations, places] = q.data;
  const demand = (emergency: boolean) => askThen({
    title: emergency ? 'Use emergency access' : 'Request access', danger: emergency, submit: emergency ? 'Get access now' : 'Send request',
    text: emergency ? 'You get the role at once. The administrators are told, and someone will look at what you did.' : 'You hold the role for a limited time once it is approved.',
    form: [{ name: 'role', label: 'Role', type: 'select', value: wantedRole, options: roles.items.filter(r => emergency ? r.settings.emergency : r.settings.requestable).map(r => ({ value: r.name, label: (r.settings.title || plain(r.name)) + (r.description ? ' – ' + r.description : '') })) },
      { name: 'place', label: 'Where', type: 'select', value: type && id ? type + ':' + id : undefined, options: [...(type && id && !places.roles.some(x => x.type === type && x.id === id) ? [{ value: type + ':' + id, label: 'What the link you followed names (' + kindWord(type) + ')' }] : []), ...places.roles.map(x => ({ value: x.type + ':' + x.id, label: x.type === 'tenant' ? 'The whole organization' : plain(x.type) + ': ' + x.name }))],
        help: 'For anything that is not in this list, ask an administrator for a link.' },
      { name: 'minutes', label: 'For how long', type: 'select', value: 60, options: [15, 60, 240, 480, 1440, 10080].filter(m => m <= Math.max(60, ...roles.items.map(r => r.settings.max_minutes ?? 0))).map(m => ({ value: m, label: duration(m) })) }, { name: 'reason', label: 'Why do you need it?', type: 'textarea', rows: 3, required: true }],
    run: v => api('POST', 'me/requests', { kind: emergency ? 'emergency' : 'role', role: v.role, object: refOf(v.place), minutes: Number(v.minutes), reason: v.reason }), done: emergency ? 'You hold the role now.' : 'Your request was sent.',
  });
  const delegate = async () => {
    const v = await ask({
      title: 'Let someone act for you', submit: 'Delegate', run: ({ what, ...v }) => api('POST', 'me/delegations', { ...v, ...what }),
      text: 'They can use the part of your rights that you name, until it ends. Without a person you get a token that does the same for whoever holds it.',
      form: [{ name: 'delegatee', label: 'Person (optional)', help: 'Their username or confirmed address.' }, { name: 'what', label: 'What they may use', type: 'own', parts: true, view: (c: Common) => <OwnThing name={c.name} of={places.objects} /> } as Field, { name: 'expires_at', label: 'Until', type: 'when', required: true }, { name: 'redelegate', label: 'They may pass it on', type: 'check' }, { name: 'reason', label: 'Reason', max: 500 }],
    });
    if (v?.token) await reveal('The token', 'It is not shown again.', v.token);
    if (v) refresh();
  };
  return <>
    {verb === 'ask' && roles.items.some(r => r.name === wantedRole && r.settings.requestable) && <p className="notice">You were invited to request the role “{roles.items.find(r => r.name === wantedRole)!.settings.title || plain(wantedRole!)}”. <Button tone="primary" onClick={() => demand(false)}>Request it</Button></p>}
    <Panel title="Your roles"><Table name="Your roles" rows={me().roles} none="You hold no administrative role." cols={[['Role', r => <span className="name"><RoleName of={r.role} /></span>], ['Applies to', r => r.scope.type === 'tenant' ? 'The whole organization' : <Mine of={r.scope} places={places} />]]} /></Panel>
    <Panel title="Your requests" note="Roles you asked for. You hold them for a limited time." actions={<>{roles.items.some(r => r.settings.emergency) && can('tenant:emergency.use') && <Button tone="danger" onClick={() => demand(true)}>Emergency access</Button>}{roles.items.some(r => r.settings.requestable) && <Button icon="plus" onClick={() => demand(false)}>Request access</Button>}</>}>
      <Requests list={requests.items} none="You have not requested anything." actions={r => ['pending', 'approved'].includes(r.state) && <Button onClick={() => act(() => api('POST', p`requests/${r.id}/end`))}>{r.state === 'pending' ? 'Withdraw' : 'Give back'}</Button>} />
    </Panel>
    <Panel title="Delegations" note="Let someone you trust use a part of your access in applications, for a while. Everything they do is recorded with both names." actions={places.objects.length > 0 && <Button icon="plus" onClick={delegate}>Delegate access</Button>}>
      {!places.objects.length && !delegations.items.length ? <Empty>You have nothing in an application that you could delegate.</Empty> : <Delegations list={delegations.items} end={d => api('DELETE', p`me/delegations/${d.id}`)} mine={d => d.delegator_id === me().user.id} />}
    </Panel>
  </>;
}
/** A place by the name that the person's own list has. */
const Mine = ({ of: r, places }: { of: { type: string; id: string }; places: Places }) => { const x = places.roles.find(x => x.type === r.type && x.id === r.id); return x ? <>{plain(x.type)} {x.name}</> : <Thing of={r} />; };

/** Where a program says who it is, if nobody here has registered it. */
const hostOf = (id: string) => /^https?:/.test(id) ? new URL(id).host : '';
const Consents = () => <Load of={() => get<Paged<Consented>>('me/consents')}>{r =>
  <Table name="Applications" rows={r.items} none={<Empty icon="apps" title="No application has access">Applications that ask to act for you appear here once you allow it.</Empty>} cols={[['Application', c => <Lead mark={<Avatar name={c.name} kind="app" />} note={<>{hostOf(c.client_id) && 'Described at ' + hostOf(c.client_id) + ' · '}Since <When at={c.granted_at} /></>}>{c.name}</Lead>], ['May', c => <Scopes of={c.scopes} />],
    ['', c => <Button tone="danger" onClick={() => sureThen('Withdraw this access?', c.name + ' can no longer act for you, and asks again next time.', 'Withdraw', () => api('DELETE', p`me/consents/${c.client_id}`), 'The access was withdrawn.')}>Withdraw</Button>]]} />}</Load>;

const allowances: Record<string, string> = { openid: 'Know who you are', profile: 'See your name', email: 'See your email address', phone: 'See your phone number', groups: 'See your groups', roles: 'See your roles', offline_access: 'Stay connected while you are away', account: 'See your account', 'account.manage': 'Change your account' };
/** What an application or a token may do. A scope of the application's own stands as it is. */
export const Scopes = ({ of }: { of: string[] }) => <>{of.map(s => <Tag key={s}>{allowances[s] ?? (scopeNames as Record<string, string>)[s] ?? s}</Tag>)}</>;
const scopeNames = { admin: 'Manage this organization with all the rights of the account', 'authz.check': 'Ask for decisions', 'authz.write': 'Change relationships', 'authz.sync': 'Copy what decisions need', scim: 'Provision people and groups (SCIM)', 'clients.register': 'Register clients', login: 'Sign people in on its own pages' };

/** API tokens at a path such as me/tokens. */
export function Tokens({ path }: { path: string }) {
  const make = async () => {
    const t = await ask({
      title: 'New API token', submit: 'Create token', run: v => api('POST', path, v),
      form: [{ name: 'name', label: 'Name', placeholder: 'Nightly export', help: 'What it is for, so that you recognize it later.', required: true, max: 100 }, { name: 'scopes', label: 'It may', type: 'checks', options: Object.entries(scopeNames).filter(([k]) => ['admin', 'authz.check', 'authz.write', 'scim', 'clients.register'].includes(k)).map(([value, label]) => ({ value, label })), value: ['authz.check'] },
        { name: 'days', label: 'Expires after', unit: 'days', type: 'number', min: 1, value: 90 },
        { name: 'networks', label: 'Only from these networks (optional)', type: 'lines', rows: 2, placeholder: '203.0.113.0/24', help: 'One per line. A stolen token is then of no use elsewhere.' }],
    });
    if (t) { await reveal('Your new token', 'Copy it now. It is not shown again.', t.token); refresh(); }
  };
  return <Load of={() => get<Paged<APIToken>>(path)} on={[path]}>{r => <Panel title="Active tokens" note="For scripts and the command line. A token acts for this account, limited to what you allow." actions={<Button icon="plus" onClick={make}>New token</Button>}>
    <Table name="API tokens" rows={r.items} none={<Empty icon="keys" title="No tokens yet">Create one for a script or a scheduled job.</Empty>} cols={[['Name', t => <span className="name">{t.name}</span>], ['May', t => <Lead note={t.networks?.length ? 'Only from ' + t.networks.join(', ') : undefined}><Scopes of={t.scopes} /></Lead>], ['Expires', t => <When at={t.expires_at} />], ['Last used', t => <Ago at={t.last_used_at} />],
      ['', t => <Button tone="danger" onClick={() => sureThen('Revoke this token?', 'Programs that use “' + t.name + '” stop working.', 'Revoke', () => api('DELETE', path + p`/${t.id}`), 'The token was revoked.')}>Revoke</Button>]]} /></Panel>}</Load>;
}

/** The parts of the account page. */
export const views: Record<string, { name: string; icon: IconName; lead?: string; show: (rest: string[]) => ReactNode }> = {
  account: { name: 'Profile', icon: 'account', lead: 'Your name and how you can be reached.', show: () => <Profile /> },
  signin: { name: 'Sign-in and security', icon: 'authentication', lead: 'How you prove that it’s you.', show: () => <SignIn /> },
  sessions: { name: 'Sessions', icon: 'sessions', lead: 'Browsers and devices that are signed in to your account. End any you don’t recognize.', show: () => <MySessions /> },
  access: { name: 'Access', icon: 'roles', lead: 'What you may do, what you asked for, and who may act for you.', show: rest => <Access ask={rest} /> },
  applications: { name: 'Applications', icon: 'apps', lead: 'Applications that you allowed to act for you.', show: () => <Consents /> },
  tokens: { name: 'API tokens', icon: 'keys', show: () => <Tokens path="me/tokens" /> },
  activity: { name: 'Activity', icon: 'audit', lead: 'What was done with your account.', show: () => <Events path="me/activity" /> },
};
