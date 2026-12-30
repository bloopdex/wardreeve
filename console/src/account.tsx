// What people do with their own account.
import type { ReactNode } from 'react';
import { ask as passkey, reason } from '../../internal/web/static/passkey.js';
import { api, at, base, can, get, me, p, readScope, refresh, scopeText, useData, wrong, type Paged } from './lib';
import type { APIToken, AuditRow, Consented, Delegation, Link as Account, Home, MyDelegations, PasskeyStart, Provider, Request, Role, Session, TOTPStart, User } from './types';
import { Ago, Button, Empty, Facts, Head, Json, Load, More, Pages, Panel, Row, State, Table, Tabs, Tag, Tags, Wait, When, act, ask, askThen, attempt, reveal, stepUp, sure, sureThen, toast, type Col } from './ui';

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
    <Facts list={[['Username', u.username], ['Name', u.name], ['Email', u.email && <>{u.email} <Confirmed u={u} /></>], ['Phone', u.phone], ['Organization', me().tenant.name], ['ID', <code>{u.id}</code>]]} />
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
    {ids.length + others.length > 0 && <Panel title="Accounts elsewhere" actions={others.map(x => <Button key={x.id} onClick={() => connect(x, f.passkeys.length + f.totps.length > 0)}>{'Connect ' + x.name}</Button>)}>
      <Table name="Accounts elsewhere" rows={ids} none="You have connected none." cols={[['Provider', x => x.connection], ['Account', x => x.subject], ['Last used', x => <When at={x.last_login_at} />],
        ['', x => <Button tone="danger" onClick={() => sureThen('Disconnect this account?', 'You can no longer sign in through ' + x.connection + '.', 'Disconnect', () => api('DELETE', p`me/identities/${x.connection_id}`))}>Disconnect</Button>]]} />
    </Panel>}
  </>;
}

/** Browser and system out of a user agent; the whole as a hint. */
export function device(ua: string): ReactNode {
  const browser = /(Edg|Firefox|Chrome|Safari)\//.exec(ua)?.[1], system = /(Windows|Android|iPhone|iPad|Mac OS|Linux)/.exec(ua)?.[1];
  return browser ? <span title={ua}>{(browser === 'Edg' ? 'Edge' : browser) + (system ? ' on ' + system : '')}</span> : ua || 'unknown';
}
export const Device = ({ of: s }: { of: Session }) => <>{device(s.user_agent)}{s.id === me().session?.id && <> <Tag tone="good">this one</Tag></>}</>;

/** Sessions of someone. end(id) ends one. */
export const Sessions = ({ list, end }: { list: Session[]; end: (id: string) => Promise<unknown> }) => <Table name="Sessions" rows={list} none="There are no sessions." cols={[
  ['Device', s => <Device of={s} />], ['Address', s => s.ip], ['Signed in', s => <When at={s.auth_time} />], ['Last seen', s => <Ago at={s.last_seen_at} />], ['Methods', s => <Tags of={s.amr} />],
  ['', s => <Button tone="danger" onClick={() => act(() => end(s.id), 'The session has ended.')}>End</Button>]]} />;

const MySessions = () => <Load of={() => get<Paged<Session>>('me/sessions')}>{r => <>
  <Sessions list={r.items} end={id => api('DELETE', p`me/sessions/${id}`)} />
  <Button tone="danger" onClick={() => sureThen('End all other sessions?', 'Every other browser and every application is signed out.', 'End them', () => api('DELETE', 'me/sessions'))}>End all others</Button></>}</Load>;

export const Requests = ({ list, actions, none }: { list: Request[]; actions: (r: Request) => ReactNode; none: string }) => <Table name="Requests" rows={list} none={none} cols={[
  ['Who', r => r.requester],
  ['What', r => r.kind === 'operation' ? <><code>{r.action}</code> on {r.object_type}:{r.object_id}</> : <>{r.kind === 'emergency' && <><Tag tone="bad">emergency</Tag> </>}{r.role} for {scopeText({ type: r.object_type, id: r.object_id })}</>],
  ['How long', r => r.minutes ? r.minutes + ' min' : '–'], ['Reason', r => r.reason], ['State', r => <><State of={r.state} />{r.state === 'pending' && ' ' + r.approvals + ' of ' + r.needed}</>],
  ['Until', r => <When at={r.expires_at} />], ['', r => <Row>{actions(r)}</Row>]]} />;

export const Delegations = ({ list, names, end, mine }: { list: Delegation[]; names?: Record<string, string>; end: (d: Delegation) => Promise<unknown>; mine: (d: Delegation) => boolean }) => <Table name="Delegations" rows={list} none="There are none." cols={[
  ['From', d => names?.[d.delegator_id] ?? <code>{d.delegator_id}</code>], ['To', d => d.delegatee_id ? names?.[d.delegatee_id] ?? <code>{d.delegatee_id}</code> : 'whoever holds the token'], ['Actions', d => <Tags of={d.actions} />], ['On', d => d.object_type + ':' + d.object_id], ['Until', d => <When at={d.expires_at} />],
  ['', d => d.revoked_at ? <Tag>ended</Tag> : mine(d) && <Button tone="danger" onClick={() => act(() => end(d), 'The delegation has ended.')}>End</Button>]]} />;

function Access() {
  const q = useData(() => Promise.all([get<Paged<Role>>('me/roles'), get<Paged<Request>>('me/requests'), get<MyDelegations>('me/delegations')]));
  if (!q.data) return <Wait on={q} />;
  const [roles, requests, delegations] = q.data;
  const demand = (emergency: boolean) => askThen({
    title: emergency ? 'Emergency access' : 'Ask for access', danger: emergency, submit: emergency ? 'Take it' : 'Ask',
    text: emergency ? 'You get the role at once. The administrators are told, and someone will look at what you did.' : 'You hold the role for a limited time once it is approved.',
    form: [{ name: 'role', label: 'Role', type: 'select', options: roles.items.filter(r => emergency ? r.settings.emergency : r.settings.requestable).map(r => ({ value: r.name, label: r.name + (r.description ? ' – ' + r.description : '') })) },
      { name: 'scope', label: 'Where', value: 'tenant', help: '“tenant” for everything, or an object such as application:ID or group:ID.', required: true },
      { name: 'minutes', label: 'Minutes', type: 'number', min: 1, value: 60 }, { name: 'reason', label: 'Why do you need it?', type: 'textarea', rows: 3, required: true }],
    run: v => api('POST', 'me/requests', { kind: emergency ? 'emergency' : 'role', role: v.role, object: readScope(v.scope), minutes: v.minutes, reason: v.reason }),
  });
  const delegate = async () => {
    const v = await ask({
      title: 'Let someone act for you', submit: 'Delegate', run: v => api('POST', 'me/delegations', v),
      text: 'They can use the part of your rights that you name, until it ends. Without a person you get a token that does the same for whoever holds it.',
      form: [{ name: 'delegatee', label: 'Person (optional)', help: 'Their username or confirmed address.' }, { name: 'actions', label: 'Actions', type: 'lines', required: true, placeholder: 'read' }, { name: 'object_type', label: 'Type of object', required: true, placeholder: 'docs.document' },
        { name: 'object_id', label: 'Its ID, or * for every one', required: true }, { name: 'expires_at', label: 'Until', type: 'when', required: true }, { name: 'redelegate', label: 'They may pass it on', type: 'check' }, { name: 'reason', label: 'Reason', max: 500 }],
    });
    if (v?.token) await reveal('The token', 'It is not shown again.', v.token);
    if (v) refresh();
  };
  return <>
    <Panel title="Your roles"><Table name="Your roles" rows={me().roles} none="You hold no role in the administration." cols={[['Role', r => r.role], ['Where', r => scopeText(r.scope)]]} /></Panel>
    <Panel title="Requests" actions={<>{roles.items.some(r => r.settings.requestable) && <Button onClick={() => demand(false)}>Ask for access</Button>}
      {roles.items.some(r => r.settings.emergency) && can('tenant:emergency.use') && <Button tone="danger" onClick={() => demand(true)}>Emergency access</Button>}</>}>
      <Requests list={requests.items} none="You have not asked for anything." actions={r => ['pending', 'approved'].includes(r.state) && <Button onClick={() => act(() => api('POST', p`requests/${r.id}/end`))}>{r.state === 'pending' ? 'Withdraw' : 'Give back'}</Button>} />
    </Panel>
    <Panel title="Delegations" actions={<Button onClick={delegate}>Delegate</Button>}>
      <Delegations list={delegations.items} names={delegations.names} end={d => api('DELETE', p`me/delegations/${d.id}`)} mine={d => d.delegator_id === me().user.id} />
    </Panel>
  </>;
}

const Consents = () => <Load of={() => get<Paged<Consented>>('me/consents')}>{r => <Panel title="Applications that may act for you">
  <Table name="Applications" rows={r.items} none="You have allowed none." cols={[['Name', c => c.name], ['May', c => <Tags of={c.scopes} />], ['Since', c => <When at={c.granted_at} />],
    ['', c => <Button tone="danger" onClick={() => sureThen('Withdraw this access?', c.name + ' can no longer act for you, and is asked again next time.', 'Withdraw', () => api('DELETE', p`me/consents/${c.client_id}`))}>Withdraw</Button>]]} /></Panel>}</Load>;

const scopeNames = { admin: 'Manage this organization with all the rights of the account', 'authz.check': 'Ask for decisions', 'authz.write': 'Change relationships', scim: 'Provision users and groups (SCIM)', 'clients.register': 'Register clients' };

/** API tokens at a path such as me/tokens. */
export function Tokens({ path }: { path: string }) {
  const make = async () => {
    const t = await ask({
      title: 'New API token', submit: 'Make the token', run: v => api('POST', path, v),
      form: [{ name: 'name', label: 'What is it for?', required: true, max: 100 }, { name: 'scopes', label: 'It may', type: 'checks', options: Object.entries(scopeNames).map(([value, label]) => ({ value, label })), value: ['authz.check'] },
        { name: 'days', label: 'Days until it expires', type: 'number', min: 1, value: 90 }],
    });
    if (t) { await reveal('Your new token', 'Copy it now. It is not shown again.', t.token); refresh(); }
  };
  return <Load of={() => get<Paged<APIToken>>(path)} on={[path]}>{r => <Panel title="API tokens" note="For programs and the command line. A token has the rights of this account that you choose, and no more." actions={<Button onClick={make}>New token</Button>}>
    <Table name="API tokens" rows={r.items} none="There are none." cols={[['Name', t => t.name], ['May', t => <Tags of={t.scopes} />], ['Expires', t => <When at={t.expires_at} />], ['Last used', t => <When at={t.last_used_at} />],
      ['', t => <Button tone="danger" onClick={() => sureThen('Revoke this token?', 'Programs that use “' + t.name + '” stop working.', 'Revoke', () => api('DELETE', path + p`/${t.id}`))}>Revoke</Button>]]} /></Panel>}</Load>;
}

export const EventDetails = ({ of: r }: { of: AuditRow }) => {
  const d = { ...r.data, ...r.personal };
  return Object.keys(d).length > 0 && <More label="Show"><Json of={d} /></More>;
};
type Named = Paged<AuditRow> & { names?: Record<string, string> };
/** Who did it, or to whom: by name, as long as the person or group exists. */
const Party = ({ of, names }: { of: string; names?: Record<string, string> }) => {
  const [type, id = ''] = of.split(':'), name = names?.[id];
  return name ? <a href={at(type + 's', id)} title={of}>{name}</a> : <>{of}</>;
};
export const eventCols = (names?: Record<string, string>): Col<AuditRow>[] => [['When', r => <When at={r.at} />], ['What', r => <code>{r.type}</code>], ['Who', r => <Party of={r.actor} names={names} />], ['On', r => <Party of={r.target} names={names} />], ['Result', r => <State of={r.outcome} />]];
export const Events = ({ path, query, none }: { path: string; query?: Record<string, any>; none?: string }) => <Pages<AuditRow, Named> path={path} query={query} name="Events" none={none ?? 'Nothing has happened.'} cols={pages => [
  ...eventCols(Object.assign({}, ...pages.map(x => x.names))), ['Details', r => <EventDetails of={r} />]]} />;

const views: Record<string, [string, () => ReactNode]> = {
  account: ['Profile', () => <Profile />], signin: ['Sign-in', () => <SignIn />], sessions: ['Sessions', () => <MySessions />], access: ['Access', () => <Access />],
  applications: ['Applications', () => <Consents />], tokens: ['API tokens', () => <Tokens path="me/tokens" />], activity: ['Activity', () => <Events path="me/activity" />],
};
// An application can send people here (?from=its client ID); the tab remembers it, also over a new sign-in.
const from = (() => { try { const id = new URLSearchParams(location.search).get('from'); if (id) sessionStorage.setItem('from', id); return sessionStorage.getItem('from'); } catch { return null; } })();
function Back() {
  const q = useData(async () => from ? await get<Home>(p`me/clients/${from}`).catch(() => null) : null);
  return q.data?.client_uri ? <a className="button" href={q.data.client_uri}>Back to {q.data.name}</a> : null;
}

export function Account([part = 'account']: string[]) {
  return <><Head title="My account" lead={'You are signed in as ' + me().user.username + '.'}><Back /></Head>
    <Tabs now={part} list={Object.entries(views).map(([k, [name]]) => k === 'account' ? [name, k] : [name, 'account', k])} />
    {views[part]?.[1]() ?? <Empty>There is no such part.</Empty>}</>;
}
