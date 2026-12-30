// What people do with their own account.
import { useState, type ReactNode } from 'react';
import { ask as passkey, reason } from '../../internal/web/static/passkey.js';
import { api, at, base, can, get, hosted, kindWord, me, p, plain, refresh, useData, words, wrong, type Paged } from './lib';
import { Brand } from './brands';
import { type IconName } from './icons';
import { ID, Named, Party, RoleName, Thing, Values, refOf } from './names';
import { Value, type Common } from './select';
import type { APIToken, AuditRow, Consented, Delegation, Link as Account, MyDelegations, OwnObject, PasskeyStart, Places, Provider, Request, Role, Session, TOTPStart, User } from './types';
import { Ago, Button, Empty, Facts, Load, More, Pages, Panel, Row, State, Table, Tag, Tags, Technical, Wait, When, act, ask, askThen, attempt, reveal, stepUp, sure, sureThen, toast, type Col, type Field } from './ui';

const keep = async (codes?: string[]) => { if (codes?.length) await reveal('Keep your recovery codes', 'Each of these codes signs you in once if you lose your device. Print them or keep them in a safe place.', codes); };

export const Confirmed = ({ u }: { u: User }) => u.email_verified ? <Tag tone="good">confirmed</Tag> : <Tag tone="warn">not confirmed</Tag>;

function Profile() {
  const u = me().user;
  const name = () => askThen({ title: 'Your name', form: [{ name: 'name', label: 'Name', value: u.name, max: 200, autocomplete: 'name' }], run: v => api('PATCH', 'me', v) });
  const email = () => askThen({
    title: 'Your email address', text: 'A link to confirm it is sent to the new address, and a notice to the old one.',
    form: [{ name: 'email', label: 'Email', type: 'email', value: u.email, required: true, autocomplete: 'email' }], run: v => api('PUT', 'me/email', v),
  });
  return <Panel title="Profile" actions={<><Button onClick={name}>Change name</Button><Button onClick={email}>Change email</Button></>}>
    <Facts list={[['Username', u.username], ['Name', u.name], ['Email', u.email && <>{u.email} <Confirmed u={u} /></>], ['Phone', u.phone], ['Organization', me().tenant.name]]} />
    {u.email && !u.email_verified && <Button onClick={() => attempt(() => api('POST', 'me/email/verify'), 'A link is on its way.')}>Send the link again</Button>}
  </Panel>;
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

function SignIn() {
  const f = me().factors!, q = useData(() => Promise.all([get<Paged<Account>>('me/identities'), get<Paged<Provider>>('me/connections')]));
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
  return <>
    <Panel title="Passkeys" note="A passkey signs you in with your fingerprint, face, screen lock or a security key. Nobody can steal it with a false page." actions={'PublicKeyCredential' in window && <Button tone="primary" onClick={addPasskey}>Add a passkey</Button>}>
      <Table name="Passkeys" rows={f.passkeys} none="You have no passkey." cols={[
        ['Name', x => x.name], ['Kind', x => x.synced ? 'Synced between your devices' : 'Only on one device'], ['Added', x => <When at={x.created_at} />], ['Last used', x => <When at={x.last_used_at} />],
        ['', x => <Button tone="danger" onClick={() => sureThen('Remove this passkey?', 'You can no longer sign in with “' + x.name + '”.', 'Remove', () => api('DELETE', p`me/passkeys/${x.id}`))}>Remove</Button>]]} />
      {!('PublicKeyCredential' in window) && <p className="small">This browser cannot make passkeys.</p>}
    </Panel>
    <Panel title="Password">
      <Facts list={[['State', f.password ? <>Set <When at={f.password_changed_at} /></> : 'You have none']]} />
      <Row><Button onClick={password}>{f.password ? 'Change' : 'Set a password'}</Button>
        {f.password && f.passkeys.length > 0 && <Button tone="danger" onClick={() => sureThen('Remove your password?', 'Afterwards only your passkeys sign you in.', 'Remove', () => api('DELETE', 'me/password'))}>Remove</Button>}</Row>
    </Panel>
    <Panel title="Authenticator app" actions={<Button onClick={addApp}>Add an app</Button>}>
      <Table name="Authenticator apps" rows={f.totps} none="You have none." cols={[['Name', x => x.name], ['Added', x => <When at={x.created_at} />],
        ['', x => <Button tone="danger" onClick={() => sureThen('Remove this app?', 'Its codes no longer work.', 'Remove', () => api('DELETE', p`me/totp/${x.id}`))}>Remove</Button>]]} />
    </Panel>
    <Panel title="Recovery codes" actions={<Button onClick={codes}>Make new codes</Button>}>
      <p>{f.recovery_codes_left ? 'You have ' + f.recovery_codes_left + ' codes left.' : 'You have no codes. They are your way back if you lose your devices.'}</p>
    </Panel>
    {ids.length + others.length > 0 && <Panel title="Accounts elsewhere" actions={others.map(x => <Button key={x.id} onClick={() => connect(x, f.passkeys.length + f.totps.length > 0)}><Brand of={x.provider} size={16} /> {'Connect ' + x.name}</Button>)}>
      <Table name="Accounts elsewhere" rows={ids} none="You have connected none." cols={[['Provider', x => <>{x.connection}<ID of={x.subject} /></>], ['Connected', x => <When at={x.created_at} />], ['Last used', x => <When at={x.last_login_at} />],
        ['', x => <Button tone="danger" onClick={() => sureThen('Disconnect this account?', 'You can no longer sign in through ' + x.connection + '.', 'Disconnect', () => api('DELETE', p`me/identities/${x.connection_id}`))}>Disconnect</Button>]]} />
    </Panel>}
  </>;
}

const methods: Record<string, string> = { hwk: 'Passkey', swk: 'Passkey', pwd: 'Password', otp: 'Code from an app', fed: 'Identity provider', rc: 'Recovery code', email: 'Code by email', sms: 'Code by text message', link: 'Link by email' };
/** How somebody signed in. That there were two factors, or that they were present, is said elsewhere. */
export const Methods = ({ of }: { of: string[] }) => <Tags of={of.filter(m => m !== 'mfa' && m !== 'user').map(m => methods[m] ?? words(m))} />;

/** Browser and system out of a user agent; the whole as a hint. */
export function device(ua: string): ReactNode {
  const browser = /(Edg|Firefox|Chrome|Safari)\//.exec(ua)?.[1], system = /(Windows|Android|iPhone|iPad|Mac OS|Linux)/.exec(ua)?.[1];
  return browser ? <span title={ua}>{(browser === 'Edg' ? 'Edge' : browser) + (system ? ' on ' + system : '')}</span> : ua || 'unknown';
}
export const Device = ({ of: s }: { of: Session }) => <>{device(s.user_agent)}{s.id === me().session?.id && <> <Tag tone="good">this one</Tag></>}</>;

/** Sessions of someone. end(id) ends one. */
export const Sessions = ({ list, end }: { list: Session[]; end: (id: string) => Promise<unknown> }) => <Table name="Sessions" rows={list} none="There are no sessions." cols={[
  ['Device', s => <Device of={s} />], ['Address', s => s.ip], ['Signed in', s => <When at={s.auth_time} />], ['Last seen', s => <Ago at={s.last_seen_at} />], ['Signed in with', s => <Methods of={s.amr} />],
  ['', s => <Button tone="danger" onClick={() => act(() => end(s.id), 'The session has ended.')}>End</Button>]]} />;

const MySessions = () => <Load of={() => get<Paged<Session>>('me/sessions')}>{r => <>
  <Sessions list={r.items} end={id => api('DELETE', p`me/sessions/${id}`)} />
  <Button tone="danger" onClick={() => sureThen('End all other sessions?', 'Every other browser and every application is signed out.', 'End them', () => api('DELETE', 'me/sessions'))}>End all others</Button></>}</Load>;

/** Where a role or relationship comes from, besides somebody's hand. */
export function Source({ of }: { of?: string }) {
  const r = of ? refOf(of) : undefined;
  if (!of) return <>by hand</>;
  if (r?.type === 'connection') return <><Named of={r} plain /></>;
  if (r?.type === 'request') return <>a request<ID of={r.id} /></>;
  return <>{of === 'scim' ? 'your directory' : words(of)}</>;
}

export const Requests = ({ list, actions, none }: { list: Request[]; actions: (r: Request) => ReactNode; none: string }) => <Table name="Requests" rows={list} none={none} cols={[
  ['Who', r => <>{r.requester}<ID of={r.requester_id} /></>],
  ['What', r => { const on = <Thing of={{ type: r.object_type, id: r.object_id }} />; return r.kind === 'operation' ? <><strong>{plain(r.action ?? '')}</strong> on {on}</> : <>{r.kind === 'emergency' && <><Tag tone="bad">emergency</Tag> </>}<strong><RoleName of={r.role ?? ''} /></strong> for {on}</>; }],
  ['How long', r => r.minutes ? duration(r.minutes) : '–'], ['Reason', r => r.reason], ['State', r => <><State of={r.state} />{r.state === 'pending' && ' ' + r.approvals + ' of ' + r.needed}</>],
  ['Until', r => <When at={r.expires_at} />], ['', r => <Row>{actions(r)}</Row>]]} />;

const duration = (min: number) => min % 1440 === 0 ? min / 1440 + (min === 1440 ? ' day' : ' days') : min % 60 === 0 ? min / 60 + (min === 60 ? ' hour' : ' hours') : min + ' minutes';

export const Delegations = ({ list, end, mine }: { list: Delegation[]; end: (d: Delegation) => Promise<unknown>; mine: (d: Delegation) => boolean }) => <Table name="Delegations" rows={list} none="There are none." cols={[
  ['From', d => <Party of={'user:' + d.delegator_id} />], ['To', d => d.delegatee_id ? <Party of={'user:' + d.delegatee_id} /> : 'whoever holds the token'], ['May', d => <Tags of={d.actions.map(plain)} />], ['On', d => <Thing of={{ type: d.object_type, id: d.object_id }} />], ['Until', d => <When at={d.expires_at} />],
  ['', d => d.revoked_at ? <Tag>ended</Tag> : mine(d) && <Button tone="danger" onClick={() => act(() => end(d), 'The delegation has ended.')}>End</Button>]]} />;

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
    title: emergency ? 'Emergency access' : 'Ask for access', danger: emergency, submit: emergency ? 'Take it' : 'Ask',
    text: emergency ? 'You get the role at once. The administrators are told, and someone will look at what you did.' : 'You hold the role for a limited time once it is approved.',
    form: [{ name: 'role', label: 'Role', type: 'select', value: wantedRole, options: roles.items.filter(r => emergency ? r.settings.emergency : r.settings.requestable).map(r => ({ value: r.name, label: (r.settings.title || plain(r.name)) + (r.description ? ' – ' + r.description : '') })) },
      { name: 'place', label: 'Where', type: 'select', value: type && id ? type + ':' + id : undefined, options: [...(type && id && !places.roles.some(x => x.type === type && x.id === id) ? [{ value: type + ':' + id, label: 'What the link you followed names (' + kindWord(type) + ')' }] : []), ...places.roles.map(x => ({ value: x.type + ':' + x.id, label: x.type === 'tenant' ? 'The whole organization' : plain(x.type) + ': ' + x.name }))],
        help: 'For anything that is not in this list, ask an administrator for a link.' },
      { name: 'minutes', label: 'For how long', type: 'select', value: 60, options: [15, 60, 240, 480, 1440, 10080].filter(m => m <= Math.max(60, ...roles.items.map(r => r.settings.max_minutes ?? 0))).map(m => ({ value: m, label: duration(m) })) }, { name: 'reason', label: 'Why do you need it?', type: 'textarea', rows: 3, required: true }],
    run: v => api('POST', 'me/requests', { kind: emergency ? 'emergency' : 'role', role: v.role, object: refOf(v.place), minutes: Number(v.minutes), reason: v.reason }), done: emergency ? 'You hold the role now.' : 'Your request is on its way.',
  });
  const delegate = async () => {
    const v = await ask({
      title: 'Let someone act for you', submit: 'Delegate', run: ({ what, ...v }) => api('POST', 'me/delegations', { ...v, ...what }),
      text: 'They can use the part of your rights that you name, until it ends. Without a person you get a token that does the same for whoever holds it.',
      form: [{ name: 'delegatee', label: 'Person (optional)', help: 'Their username or confirmed address.' }, { name: 'what', label: 'With what', type: 'own', parts: true, view: (c: Common) => <OwnThing name={c.name} of={places.objects} /> } as Field, { name: 'expires_at', label: 'Until', type: 'when', required: true }, { name: 'redelegate', label: 'They may pass it on', type: 'check' }, { name: 'reason', label: 'Reason', max: 500 }],
    });
    if (v?.token) await reveal('The token', 'It is not shown again.', v.token);
    if (v) refresh();
  };
  return <>
    <Panel title="Your roles"><Table name="Your roles" rows={me().roles} none="You hold no role in the administration." cols={[['Role', r => <RoleName of={r.role} />], ['Where', r => r.scope.type === 'tenant' ? 'The whole organization' : <Mine of={r.scope} places={places} />]]} /></Panel>
    {verb === 'ask' && roles.items.some(r => r.name === wantedRole && r.settings.requestable) && <p className="notice">Somebody sent you here to ask for the role “{roles.items.find(r => r.name === wantedRole)!.settings.title || plain(wantedRole!)}”. <Button tone="primary" onClick={() => demand(false)}>Ask for it</Button></p>}
    <Panel title="Requests" actions={<>{roles.items.some(r => r.settings.requestable) && <Button onClick={() => demand(false)}>Ask for access</Button>}
      {roles.items.some(r => r.settings.emergency) && can('tenant:emergency.use') && <Button tone="danger" onClick={() => demand(true)}>Emergency access</Button>}</>}>
      <Requests list={requests.items} none="You have not asked for anything." actions={r => ['pending', 'approved'].includes(r.state) && <Button onClick={() => act(() => api('POST', p`requests/${r.id}/end`))}>{r.state === 'pending' ? 'Withdraw' : 'Give back'}</Button>} />
    </Panel>
    <Panel title="Delegations" note="Somebody you trust can use a part of your access in applications, for a while. Everything they do is recorded with both names." actions={places.objects.length > 0 && <Button onClick={delegate}>Delegate</Button>}>
      {!places.objects.length && !delegations.items.length ? <Empty>There is nothing of yours in an application that you could delegate.</Empty> : <Delegations list={delegations.items} end={d => api('DELETE', p`me/delegations/${d.id}`)} mine={d => d.delegator_id === me().user.id} />}
    </Panel>
  </>;
}
/** A place by the name that the person's own list has. */
const Mine = ({ of: r, places }: { of: { type: string; id: string }; places: Places }) => { const x = places.roles.find(x => x.type === r.type && x.id === r.id); return x ? <>{plain(x.type)} {x.name}</> : <Thing of={r} />; };

const Consents = () => <Load of={() => get<Paged<Consented>>('me/consents')}>{r => <Panel title="Applications that may act for you">
  <Table name="Applications" rows={r.items} none="You have allowed none." cols={[['Name', c => c.name], ['May', c => <Scopes of={c.scopes} />], ['Since', c => <When at={c.granted_at} />],
    ['', c => <Button tone="danger" onClick={() => sureThen('Withdraw this access?', c.name + ' can no longer act for you, and is asked again next time.', 'Withdraw', () => api('DELETE', p`me/consents/${c.client_id}`))}>Withdraw</Button>]]} /></Panel>}</Load>;

const allowances: Record<string, string> = { openid: 'Know who you are', profile: 'See your name', email: 'See your email address', phone: 'See your phone number', groups: 'See your groups', roles: 'See your roles', offline_access: 'Stay connected while you are away', account: 'See your account', 'account.manage': 'Change your account' };
/** What an application or a token may do. A scope of the application's own stands as it is. */
export const Scopes = ({ of }: { of: string[] }) => <>{of.map(s => <Tag key={s}>{allowances[s] ?? (scopeNames as Record<string, string>)[s] ?? s}</Tag>)}</>;
const scopeNames = { admin: 'Manage this organization with all the rights of the account', 'authz.check': 'Ask for decisions', 'authz.write': 'Change relationships', 'authz.sync': 'Copy what decisions need', scim: 'Provision people and groups (SCIM)', 'clients.register': 'Register clients', login: 'Sign people in on its own pages' };

/** API tokens at a path such as me/tokens. */
export function Tokens({ path }: { path: string }) {
  const make = async () => {
    const t = await ask({
      title: 'New API token', submit: 'Make the token', run: v => api('POST', path, v),
      form: [{ name: 'name', label: 'What is it for?', required: true, max: 100 }, { name: 'scopes', label: 'It may', type: 'checks', options: Object.entries(scopeNames).filter(([k]) => ['admin', 'authz.check', 'authz.write', 'scim', 'clients.register'].includes(k)).map(([value, label]) => ({ value, label })), value: ['authz.check'] },
        { name: 'days', label: 'Days until it expires', type: 'number', min: 1, value: 90 }],
    });
    if (t) { await reveal('Your new token', 'Copy it now. It is not shown again.', t.token); refresh(); }
  };
  return <Load of={() => get<Paged<APIToken>>(path)} on={[path]}>{r => <Panel title="API tokens" note="For programs and the command line. A token has the rights of this account that you choose, and no more." actions={<Button onClick={make}>New token</Button>}>
    <Table name="API tokens" rows={r.items} none="There are none." cols={[['Name', t => t.name], ['May', t => <Scopes of={t.scopes} />], ['Expires', t => <When at={t.expires_at} />], ['Last used', t => <When at={t.last_used_at} />],
      ['', t => <Button tone="danger" onClick={() => sureThen('Revoke this token?', 'Programs that use “' + t.name + '” stop working.', 'Revoke', () => api('DELETE', path + p`/${t.id}`))}>Revoke</Button>]]} /></Panel>}</Load>;
}

export const EventDetails = ({ of: r }: { of: AuditRow }) => {
  const { user_agent, request_id, ...d }: Record<string, any> = { ...r.data, ...r.personal };
  return Object.keys(d).length + (user_agent ? 1 : 0) > 0 && <More label="Show">{user_agent && <p>From {device(user_agent)}</p>}<Values of={d} />{request_id && !hosted && <p><a href={at('audit', '', '', '', '', '', request_id)}>All that the same request did</a></p>}<Technical of={{ Type: r.type, Actor: r.actor, Target: r.target, Request: request_id, Data: r.data }} /></More>;
};
const On = ({ of }: { of: string }) => { const r = refOf(of); return r && r.type !== 'user' ? <Thing of={r} /> : <Party of={of} />; };
export const eventCols: Col<AuditRow>[] = [['When', r => <When at={r.at} />], ['What', r => <>{r.title || plain(r.type)}<ID of={r.type} /></>], ['Who', r => <Party of={r.actor} />], ['On', r => <On of={r.target} />], ['Result', r => <State of={r.outcome} />]];
export const Events = ({ path, query, none }: { path: string; query?: Record<string, any>; none?: string }) => <Pages<AuditRow> path={path} query={query} name="Events" none={none ?? 'Nothing has happened.'} cols={[...eventCols, ['Details', r => <EventDetails of={r} />]]} />;

/** The parts of the account page: name, icon, content. */
export const views: Record<string, [string, IconName, (rest: string[]) => ReactNode]> = {
  account: ['Profile', 'users', () => <Profile />], signin: ['Sign-in and security', 'authentication', () => <SignIn />], sessions: ['Sessions', 'sessions', () => <MySessions />], access: ['Access', 'roles', rest => <Access ask={rest} />],
  applications: ['Applications', 'apps', () => <Consents />], tokens: ['API tokens', 'keys', () => <Tokens path="me/tokens" />], activity: ['Activity', 'audit', () => <Events path="me/activity" />],
};
