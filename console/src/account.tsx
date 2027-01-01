// What people do with their own account.
import { useEffect, useState, type ReactNode } from 'react';
import { ask as passkey, known, reason } from '../../internal/web/static/passkey.js';
import { word, capital, api, base, can, download, get, kindWord, legible, me, p, plain, refresh, speak, useData, words, wrong, type Paged } from './lib';
import { Brand } from './brands';
import { Events, device } from './events';
import { Icon, type IconName } from './icons';
import { ID, Named, Party, RoleName, Thing, refOf, ways } from './names';
import { Value, type Common } from './select';
import type { APIToken, Consented, MyApplication, Delegation, Link as Account, MyDelegations, OwnObject, PasskeyStart, Places, Provider, Request, Role, Session, TOTPStart, User } from './types';
import { Ago, Avatar, Button, Empty, Facts, Lead, Load, Panel, Setting, State, Table, Tag, Tags, Wait, When, act, ask, askThen, attempt, reveal, stepUp, sure, sureThen, toast, type Field } from './ui';
import { autonym, comma, languages, tr, trn } from './i18n.ts';

const keep = async (codes?: string[]) => { if (codes?.length) await reveal(tr`Keep your recovery codes`, tr`Each of these codes signs you in once if you lose your device. Print them or keep them in a safe place.`, codes); };

export const Confirmed = ({ u }: { u: User }) => u.email_verified ? <Tag tone="good">{tr`Verified`}</Tag> : <Tag tone="warn">{tr`Not verified`}</Tag>;

/** Which language somebody reads. */
export const languageField = (value: string | undefined, none: string): Field => ({ name: 'language', label: tr`Language`, type: 'select', value: value ?? '', options: [{ value: '', label: none }, ...languages.map(k => ({ value: k, label: autonym(k) }))] });

function Profile() {
  const u = me().user, next = me().pending_email;
  const name = () => askThen({ title: tr`Your name`, form: [{ name: 'name', label: tr`Name`, value: u.name, max: 200, autocomplete: 'name' }], run: v => api('PATCH', 'me', v) });
  const language = () => ask({ title: tr`Your language`, form: [languageField(u.language, tr`That of your browser`)], run: v => speak(v.language) });
  const email = () => askThen({
    title: tr`Your email address`, text: tr`A link goes to the new address. Once you open it, the address is changed; until then the old one stays.`, done: tr`Now open the link in the mail to the new address.`,
    form: [{ name: 'email', label: tr`Email`, type: 'email', value: u.email, required: true, autocomplete: 'email' }], run: v => api('PUT', 'me/email', v),
  });
  const leave = async () => { if (await sure(tr`Delete your account?`, tr`You lose access to everything that you use it for. Nobody can bring it back.`, tr`Delete my account`, () => api('DELETE', 'me'))) location.href = base + '/login'; };
  return <div className="settings">
    <Setting title={tr`Name`} note={tr`Shown to colleagues and to applications you sign in to.`}><Lead mark={<Avatar name={u.name || u.username} big />} note={u.username}>{u.name || tr`No name yet`}</Lead><p className="below-it"><Button onClick={name}>{tr`Change name`}</Button></p></Setting>
    <Setting title={tr`Email`} note={tr`Used for sign-in links, codes and security notices.`}>{u.email ? <p>{u.email} <Confirmed u={u} /></p> : <p className="none">{tr`No email address`}</p>}{next && <p className="small">{tr`Waiting for you to open the link that was sent to ${next}.`}</p>}<div className="row"><Button onClick={email}>{u.email ? tr`Change email` : tr`Add an email address`}</Button>{(next || u.email && !u.email_verified) && <Button onClick={() => attempt(() => api('POST', 'me/email/verify'), tr`A verification link is on its way.`)}>{tr`Send the link again`}</Button>}</div></Setting>
    {languages.length > 1 && <Setting title={tr`Language`} note={tr`Of these pages, and of the mails you get. Applications can learn it too.`}><p>{u.language ? autonym(u.language) : tr`That of your browser`}</p><p className="below-it"><Button onClick={language}>{tr`Change language`}</Button></p></Setting>}
    <Setting title={tr`Organization`}><Facts list={[[tr`Organization`, me().tenant.name], !!u.phone && [tr`Phone`, u.phone]]} /></Setting>
    <Setting title={tr`Your data`} note={tr`Everything that is kept about you, as one JSON file.`}><Button icon="download" onClick={() => attempt(() => download('me/export', 'my-data.json'), tr`Your data was saved.`)}>{tr`Download my data`}</Button></Setting>
    {me().self_delete && <Setting title={tr`Delete account`} note={tr`Your account, your access and your personal data are erased for good.`}><Button tone="danger" onClick={leave}>{tr`Delete my account`}</Button></Setting>}
  </div>;
}

async function addPasskey() {
  const start = await attempt(() => api<PasskeyStart>('POST', 'me/passkeys/options'));
  if (!start || start === true) return;
  let response: unknown;
  try { response = await passkey('create', start.options); } catch (e) { toast(reason(e, { cancelled: tr`That was cancelled or took too long. Try again.`, known: tr`This device already has a passkey for the account.`, failed: tr`The passkey did not work.` }), true); return; }
  const got = await ask({
    title: tr`Name this passkey`, form: [{ name: 'name', label: tr`Name`, value: tr`My device`, help: tr`So that you recognize it later, such as “Phone” or “Key on my keyring”.`, max: 60 }],
    run: v => api('POST', 'me/passkeys', { ceremony: start.ceremony, response, name: v.name }),
  });
  if (got) { await keep(got.recovery_codes); refresh(); }
}

async function addApp() {
  const s = await attempt(() => api<TOTPStart>('POST', 'me/totp'));
  if (!s || s === true) return;
  const got = await ask({
    title: tr`Add an authenticator app`, submit: tr`Confirm`, run: v => api('POST', 'me/totp/confirm', v),
    body: <><ol><li>{tr`Scan this code with an authenticator app.`}</li><li>{tr`Enter the six digits it shows.`}</li></ol>
      {s.qr && <img className="qr" src={s.qr} alt={tr`Code to scan. The key below it says the same.`} />}<p className="small">{tr`Or type this key into the app: ${<code className="key">{s.key}</code>}`}</p></>,
    form: [{ name: 'code', label: tr`Six digits from the app`, required: true, autocomplete: 'one-time-code' }, { name: 'name', label: tr`Name`, value: tr`Authenticator app`, max: 60 }],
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
    title: tr`New password`, text: tr`At least ${me().min_password} characters. All your other sessions end.`,
    form: [{ name: 'password', label: tr`New password`, type: 'password', required: true, autocomplete: 'new-password' }], run: v => api('PUT', 'me/password', v),
  });
  const codes = async () => {
    const v = await sure(tr`Make new recovery codes?`, tr`The old ones stop working.`, tr`Make new codes`, () => api('POST', 'me/recovery-codes'));
    if (v) { await keep(v.recovery_codes); refresh(); }
  };
  return <div className="settings">
    <Setting title={tr`Passkeys`} note={tr`Sign in with your fingerprint, face, screen lock or a security key. Passkeys cannot be stolen by a fake page.`}>
      {f.passkeys.length > 0 ? <ul className="rows">{f.passkeys.map(x => <li key={x.id}><Icon name="keys" /><Lead note={<>{x.synced ? tr`Synced between your devices` : tr`Stored on one device`} · {x.last_used_at ? <>{tr`used ${<Ago at={x.last_used_at} />}`}</> : tr`never used`}</>}>{x.name}</Lead>
        <Button tone="danger" label={tr`Remove ${x.name}`} icon="trash" onClick={() => sureThen(tr`Remove this passkey?`, tr`You can no longer sign in with “${x.name}”.`, tr`Remove`, () => api('DELETE', p`me/passkeys/${x.id}`), tr`The passkey was removed.`)} /></li>)}</ul> : <p className="none">{tr`You have no passkey yet.`}</p>}
      {'PublicKeyCredential' in window ? <p className="below-it"><Button icon="plus" tone={f.passkeys.length ? undefined : 'primary'} onClick={addPasskey}>{tr`Add a passkey`}</Button></p> : <p className="small">{tr`This browser cannot create passkeys.`}</p>}</Setting>
    <Setting title={tr`Password`} note={f.password && f.passkeys.length > 0 ? tr`Your passkeys already sign you in, so you can remove it.` : undefined}>
      <p>{f.password ? <>{tr`Last changed ${<Ago at={f.password_changed_at} />}`}</> : <span className="none">{tr`You have no password.`}</span>}</p>
      <div className="row"><Button onClick={password}>{f.password ? tr`Change password` : tr`Set a password`}</Button>
        {f.password && f.passkeys.length > 0 && <Button tone="danger" onClick={() => sureThen(tr`Remove your password?`, tr`Afterwards only your passkeys sign you in.`, tr`Remove`, () => api('DELETE', 'me/password'), tr`Your password was removed.`)}>{tr`Remove password`}</Button>}</div></Setting>
    <Setting title={tr`Authenticator app`} note={tr`A second step after your password: six digits from an app on your phone.`}>
      {f.totps.length > 0 ? <ul className="rows">{f.totps.map(x => <li key={x.id}><Icon name="clock" /><Lead note={<>{tr`Added ${<When at={x.created_at} />}`}</>}>{x.name}</Lead>
        <Button tone="danger" label={tr`Remove ${x.name}`} icon="trash" onClick={() => sureThen(tr`Remove this app?`, tr`Its codes no longer work.`, tr`Remove`, () => api('DELETE', p`me/totp/${x.id}`), tr`The app was removed.`)} /></li>)}</ul> : <p className="none">{tr`No app is set up.`}</p>}
      <p className="below-it"><Button icon="plus" onClick={addApp}>{tr`Add an app`}</Button></p></Setting>
    <Setting title={tr`Recovery codes`} note={tr`Each signs you in once if you lose your devices.`}>
      <p>{f.recovery_codes_left ? trn(f.recovery_codes_left, '# code left.', '# codes left.') : tr`You have no codes. They are your way back if you lose your devices.`}</p><Button onClick={codes}>{tr`Make new codes`}</Button></Setting>
    {ids.length + others.length > 0 && <Setting title={tr`Connected accounts`} note={tr`Sign in through another provider.`}>
      {ids.length > 0 && <ul className="rows">{ids.map(x => <li key={x.connection_id}><Icon name="connections" /><Lead note={<>{x.last_login_at ? tr`Connected ${<When at={x.created_at} />} · used ${<Ago at={x.last_login_at} />}` : tr`Connected ${<When at={x.created_at} />}`}<ID of={x.subject} /></>}>{x.connection}</Lead>
        <Button tone="danger" onClick={() => sureThen(tr`Disconnect this account?`, tr`You can no longer sign in through ${x.connection}.`, tr`Disconnect`, () => api('DELETE', p`me/identities/${x.connection_id}`))}>{tr`Disconnect`}</Button></li>)}</ul>}
      {others.length > 0 && <div className="row below-it">{others.map(x => <Button key={x.id} onClick={() => connect(x, f.passkeys.length + f.totps.length > 0)}><Brand of={x.provider} size={16} />{tr`Connect ${x.name}`}</Button>)}</div>}</Setting>}
  </div>;
}

/** How somebody signed in. That there were two factors, or that they were present, is said elsewhere. */
export const Methods = ({ of }: { of: string[] }) => <>{of.filter(m => m !== 'mfa' && m !== 'user').map(m => ways[m] ?? words(m)).join(' + ')}</>;

export const Device = ({ of: s }: { of: Session }) => <>{device(s.user_agent)}{s.id === me().session?.id && <> <Tag>{tr`This device`}</Tag></>}</>;

/** Sessions of someone. end(id) ends one. */
export const Sessions = ({ list, end }: { list: Session[]; end: (id: string) => Promise<unknown> }) => <Table name={tr`Sessions`} rows={list} none={<Empty icon="sessions" title={tr`No active sessions`}>{tr`A session starts with every sign-in.`}</Empty>} cols={[
  [tr`Device`, s => <Lead note={s.ip}><Device of={s} /></Lead>], [tr`Signed in with`, s => <Methods of={s.amr} />], [tr`Signed in`, s => <When at={s.auth_time} />], [tr`Last active`, s => <Ago at={s.last_seen_at} />],
  ['', s => <Button onClick={() => act(() => end(s.id), tr`The session has ended.`)}>{tr`End`}</Button>]]} />;

const MySessions = () => <Load of={() => get<Paged<Session>>('me/sessions')}>{r => <>
  <Sessions list={r.items} end={id => api('DELETE', p`me/sessions/${id}`)} />
  {r.items.length > 1 && <Button tone="danger" onClick={() => sureThen(tr`End all other sessions?`, tr`Every other browser and every application is signed out.`, tr`End all others`, () => api('DELETE', 'me/sessions'), tr`All other sessions have ended.`)}>{tr`End all other sessions`}</Button>}</>}</Load>;

/** Where a role or relationship comes from, besides somebody's hand. */
export function Source({ of }: { of?: string }) {
  const r = of ? refOf(of) : undefined;
  if (!of) return <>{tr`Direct`}</>;
  if (r?.type === 'connection') return <><Named of={r} plain /></>;
  if (r?.type === 'request') return <>{tr`Approved request ${<ID of={r.id} />}`}</>;
  return <>{of === 'scim' ? tr`Your directory (SCIM)` : plain(words(of))}</>;
}

/** What is said before access is taken away: not every application asks. */
export const lasting = tr`Applications that do not ask this server accept a token that they have until it expires, usually for a few minutes.`;

/** The values that an approval is for, as in “amount = 500”. */
const valuesOf = (d: NonNullable<Request['details']>) => [d.attributes, d.context].flatMap(x => Object.entries(x ?? {}).map(([k, v]) => `${plain(k)} = ${legible(v)}`)).join(comma);

/** What a request is for. */
const What = ({ of: r }: { of: Request }) => { const on = <Thing of={{ type: r.object_type, id: r.object_id }} />; return <Lead note={r.kind === 'operation' ? <>{tr`on ${on}`}</> : <>{on}{r.minutes ? ' · ' + duration(r.minutes) : ''}</>}>{r.kind === 'operation' ? plain(r.action ?? '') : <RoleName of={r.role ?? ''} />}{r.kind === 'emergency' && <> <Tag tone="bad">{tr`Emergency`}</Tag></>}</Lead>; };

export const Requests = ({ list, actions, none }: { list: Request[]; actions: (r: Request) => ReactNode; none: ReactNode }) => <Table name={tr`Requests`} rows={list} none={none} cols={[
  [tr`Requested by`, r => <Lead mark={<Avatar name={r.requester} />}>{r.requester}<ID of={r.requester_id} /></Lead>],
  [tr`Access`, r => <What of={r} />],
  [tr`Reason`, r => r.details ? <Lead note={tr`only for ${valuesOf(r.details)}`}>{r.reason}</Lead> : r.reason], [tr`Status`, r => <Lead note={r.state === 'pending' ? trn(r.needed, '{0} of # approval', '{0} of # approvals', r.approvals) : r.expires_at && <>{tr`until ${<When at={r.expires_at} />}`}</>}><State of={r.state} /></Lead>], ['', r => <div className="row">{actions(r)}</div>]]} />;

/** The two answers to a request that waits for somebody else than the one who asked. */
export function Decide({ on: r }: { on: Request }) {
  const decide = (r: Request, approve: boolean) => askThen({
    title: approve ? tr`Approve this request?` : tr`Deny this request?`, text: <><What of={r} />{r.details && <p>{tr`only for ${valuesOf(r.details)}`}</p>}<p>{r.requester + ': ' + r.reason}</p></>, danger: !approve, submit: approve ? tr`Approve` : tr`Deny`,
    form: [{ name: 'comment', label: tr`Comment (optional)`, max: 1000 }], run: v => api('POST', p`requests/${r.id}/decide`, { approve, comment: v.comment }), done: approve ? tr`The request was approved.` : tr`The request was denied.`,
  });
  return r.state === 'pending' && r.requester_id !== me().user.id && <><Button onClick={() => decide(r, false)}>{tr`Deny`}</Button><Button tone="primary" onClick={() => decide(r, true)}>{tr`Approve`}</Button></>;
}

const duration = (min: number) => min % 1440 === 0 ? trn(min / 1440, '# day', '# days') : min % 60 === 0 ? trn(min / 60, '# hour', '# hours') : trn(min, '# minute', '# minutes');

export const Delegations = ({ list, end, mine }: { list: Delegation[]; end: (d: Delegation) => Promise<unknown>; mine: (d: Delegation) => boolean }) => <Table name={tr`Delegations`} rows={list} none={tr`Nobody has delegated anything.`} cols={[
  [tr`From`, d => <Party of={'user:' + d.delegator_id} />], [tr`To`, d => d.delegatee_id ? <Party of={'user:' + d.delegatee_id} /> : tr`Whoever holds the token`], [tr`May`, d => <Tags of={d.actions.map(plain)} />], [tr`On`, d => <Thing of={{ type: d.object_type, id: d.object_id }} />], [tr`Until`, d => <When at={d.expires_at} />],
  ['', d => d.revoked_at ? <Tag>{tr`Ended`}</Tag> : mine(d) && <Button onClick={() => act(() => end(d), tr`The delegation has ended.`)}>{tr`End`}</Button>]]} />;

/** What one may do with something of one's own, chosen by name: an object, then actions on it. */
function OwnThing({ name, of }: { name: string; of: OwnObject[] }) {
  const types = [...new Set(of.map(o => o.type))], [n, choose] = useState('0'), [acts, act] = useState<string[]>([]);
  const all = n.startsWith('*') ? n.slice(1) : undefined, o = all ? { type: all, id: '*', actions: [...new Set(of.filter(x => x.type === all).flatMap(x => x.actions))].sort() } : of[Number(n)]!;
  return <><Value name={name} value={{ object_type: o.type, object_id: o.id, actions: acts.filter(a => o.actions.includes(a)) }} problem={acts.some(a => o.actions.includes(a)) ? undefined : tr`Choose at least one thing that they may do.`} />
    <label htmlFor={name + 'o'}>{tr`Which`}</label><select id={name + 'o'} value={n} onChange={ev => choose(ev.target.value)}>{types.map(t => <optgroup key={t} label={capital(kindWord(t)) + 's'}>{of.map((x, i) => x.type === t && <option key={i} value={i}>{x.name || capital(kindWord(t)) + ' ' + (x.id.length > 24 ? '…' + x.id.slice(-4) : x.id)}</option>)}<option value={'*' + t}>{tr`Every ${kindWord(t)} that you can use`}</option></optgroup>)}</select>
    <p className="field-title">{tr`They may`}</p>{o.actions.map(a => <label key={a} className="check"><input type="checkbox" checked={acts.includes(a)} onChange={ev => act(ev.target.checked ? [...acts, a] : acts.filter(x => x !== a))} /><span>{plain(a)}</span></label>)}</>;
}

/** ask names a role, and perhaps the type and ID of a place: an application or a colleague can send such a link. */
function Access({ ask: [verb, wantedRole, type, id] = [] }: { ask?: string[] }) {
  const q = useData(() => Promise.all([get<Paged<Role>>('me/roles'), get<Paged<Request>>('me/requests'), get<MyDelegations>('me/delegations'), get<Places>('me/places'), get<Paged<Request>>('requests', { state: 'pending', mine: true })]));
  if (!q.data) return <Wait on={q} />;
  const [roles, requests, delegations, places, waiting] = q.data;
  const demand = (emergency: boolean) => askThen({
    title: emergency ? tr`Use emergency access` : tr`Request access`, danger: emergency, submit: emergency ? tr`Get access now` : tr`Send request`,
    text: emergency ? tr`You get the role at once. The administrators are told, and someone will look at what you did.` : tr`You hold the role for a limited time once it is approved.`,
    form: [{ name: 'role', label: tr`Role`, type: 'select', value: wantedRole, options: roles.items.filter(r => emergency ? r.settings.emergency : r.settings.requestable).map(r => ({ value: r.name, label: (r.settings.title || word(r.name)) + (r.description ? ' – ' + r.description : '') })) },
      { name: 'place', label: tr`Where`, type: 'select', value: type && id ? type + ':' + id : undefined, options: [...(type && id && !places.roles.some(x => x.type === type && x.id === id) ? [{ value: type + ':' + id, label: tr`What the link you followed names (${kindWord(type)})` }] : []), ...places.roles.map(x => ({ value: x.type + ':' + x.id, label: x.type === 'tenant' ? tr`The whole organization` : capital(kindWord(x.type)) + ': ' + x.name }))],
        help: tr`For anything that is not in this list, ask an administrator for a link.` },
      { name: 'minutes', label: tr`For how long`, type: 'select', value: 60, options: [15, 60, 240, 480, 1440, 10080].filter(m => m <= Math.max(60, ...roles.items.map(r => r.settings.max_minutes ?? 0))).map(m => ({ value: m, label: duration(m) })) }, { name: 'reason', label: tr`Why do you need it?`, type: 'textarea', rows: 3, required: true }],
    run: v => api('POST', 'me/requests', { kind: emergency ? 'emergency' : 'role', role: v.role, object: refOf(v.place), minutes: Number(v.minutes), reason: v.reason }), done: emergency ? tr`You hold the role now.` : tr`Your request was sent.`,
  });
  const delegate = async () => {
    const v = await ask({
      title: tr`Let someone act for you`, submit: tr`Delegate`, run: ({ what, ...v }) => api('POST', 'me/delegations', { ...v, ...what }),
      text: tr`They can use the part of your rights that you name, until it ends. Without a person you get a token that does the same for whoever holds it.`,
      form: [{ name: 'delegatee', label: tr`Person (optional)`, help: tr`Their username or confirmed address.` }, { name: 'what', label: tr`What they may use`, type: 'own', parts: true, view: (c: Common) => <OwnThing name={c.name} of={places.objects} /> } as Field, { name: 'expires_at', label: tr`Until`, type: 'when', required: true }, { name: 'redelegate', label: tr`They may pass it on`, type: 'check' }, { name: 'reason', label: tr`Reason`, max: 500 }],
    });
    if (v?.token) await reveal(tr`The token`, tr`It is not shown again.`, v.token);
    if (v) refresh();
  };
  return <>
    {verb === 'ask' && roles.items.some(r => r.name === wantedRole && r.settings.requestable) && <p className="notice">{tr`You were invited to request the role “${roles.items.find(r => r.name === wantedRole)!.settings.title || word(wantedRole!)}”.`}{' '}<Button tone="primary" onClick={() => demand(false)}>{tr`Request it`}</Button></p>}
    {waiting.items.length > 0 && <Panel title={tr`Waiting for your decision`} note={tr`What others want to do with something that you are in charge of.`}><Requests list={waiting.items} none="" actions={r => <Decide on={r} />} /></Panel>}
    <Panel title={tr`Your roles`}><Table name={tr`Your roles`} rows={me().roles} none={tr`You hold no administrative role.`} cols={[[tr`Role`, r => <span className="name"><RoleName of={r.role} /></span>], [tr`Applies to`, r => r.scope.type === 'tenant' ? tr`The whole organization` : <Mine of={r.scope} places={places} />]]} /></Panel>
    <Panel title={tr`Your requests`} note={tr`Roles you asked for. You hold them for a limited time.`} actions={<>{roles.items.some(r => r.settings.emergency) && can('tenant:emergency.use') && <Button tone="danger" onClick={() => demand(true)}>{tr`Emergency access`}</Button>}{roles.items.some(r => r.settings.requestable) && <Button icon="plus" onClick={() => demand(false)}>{tr`Request access`}</Button>}</>}>
      <Requests list={requests.items} none={tr`You have not requested anything.`} actions={r => ['pending', 'approved'].includes(r.state) && <Button onClick={() => act(() => api('POST', p`requests/${r.id}/end`))}>{r.state === 'pending' ? tr`Withdraw` : tr`Give back`}</Button>} />
    </Panel>
    <Panel title={tr`Delegations`} note={tr`Let someone you trust use a part of your access in applications, for a while. Everything they do is recorded with both names.`} actions={places.objects.length > 0 && <Button icon="plus" onClick={delegate}>{tr`Delegate access`}</Button>}>
      {!places.objects.length && !delegations.items.length ? <Empty>{tr`You have nothing in an application that you could delegate.`}</Empty> : <Delegations list={delegations.items} end={d => api('DELETE', p`me/delegations/${d.id}`)} mine={d => d.delegator_id === me().user.id} />}
    </Panel>
  </>;
}
/** A place by the name that the person's own list has. */
const Mine = ({ of: r, places }: { of: { type: string; id: string }; places: Places }) => { const x = places.roles.find(x => x.type === r.type && x.id === r.id); return x ? <>{capital(kindWord(x.type))} {x.name}</> : <Thing of={r} />; };

/** Where a program says who it is, if nobody here has registered it. */
const hostOf = (id: string) => /^https?:/.test(id) ? new URL(id).host : '';
const MyApplications = () => <Load of={() => get<Paged<MyApplication>>('me/applications')}>{r => r.items.length > 0 && <Panel title={tr`Open an application`}><ul className="offers">{r.items.map(x => <li key={x.client_id}><a href={x.uri}><Avatar name={x.name} kind="app" /><strong>{x.name}</strong><p>{hostOf(x.uri)}</p></a></li>)}</ul></Panel>}</Load>;

const Consents = () => <Load of={() => get<Paged<Consented>>('me/consents')}>{r =>
  <Table name={tr`Applications`} rows={r.items} none={<Empty icon="apps" title={tr`No application has access`}>{tr`Applications that ask to act for you appear here once you allow it.`}</Empty>} cols={[[tr`Application`, c => <Lead mark={<Avatar name={c.name} kind="app" />} note={<>{hostOf(c.client_id) && tr`Described at ${hostOf(c.client_id)}` + ' · '}{tr`Since ${<When at={c.granted_at} />}`}</>}>{c.name}</Lead>], [tr`May`, c => <Scopes of={c.scopes} />],
    ['', c => <Button tone="danger" onClick={() => sureThen(tr`Withdraw this access?`, tr`${c.name} can no longer act for you, and asks again next time.`, tr`Withdraw`, () => api('DELETE', p`me/consents/${c.client_id}`), tr`The access was withdrawn.`)}>{tr`Withdraw`}</Button>]]} />}</Load>;

const allowances: Record<string, string> = { openid: tr`Know who you are`, profile: tr`See your name`, email: tr`See your email address`, phone: tr`See your phone number`, groups: tr`See your groups`, roles: tr`See your roles`, offline_access: tr`Stay connected while you are away`, account: tr`See your account and its activity, change your name, and end your sessions`, 'account.manage': tr`Change how you sign in: password, passkeys, authenticator apps and connected accounts` };
/** What an application or a token may do. A scope of the application's own stands as it is. */
export const Scopes = ({ of }: { of: string[] }) => <>{of.map(s => <Tag key={s}>{allowances[s] ?? (scopeNames as Record<string, string>)[s] ?? s}</Tag>)}</>;
const scopeNames = { admin: tr`Manage this organization with all the rights of the account`, 'authz.check': tr`Ask for decisions`, 'authz.write': tr`Change relationships`, 'authz.sync': tr`Copy what decisions need`, scim: tr`Provision people and groups (SCIM)`, 'clients.register': tr`Register clients`, login: tr`Sign people in on its own pages` };

/** API tokens at a path such as me/tokens. */
export function Tokens({ path }: { path: string }) {
  const make = async () => {
    const t = await ask({
      title: tr`New API token`, submit: tr`Create token`, run: v => api('POST', path, v),
      form: [{ name: 'name', label: tr`Name`, placeholder: tr`Nightly export`, help: tr`What it is for, so that you recognize it later.`, required: true, max: 100 }, { name: 'scopes', label: tr`It may`, type: 'checks', options: Object.entries(scopeNames).filter(([k]) => ['admin', 'authz.check', 'authz.write', 'scim', 'clients.register'].includes(k)).map(([value, label]) => ({ value, label })), value: ['authz.check'] },
        { name: 'days', label: tr`Expires after`, unit: tr`days`, type: 'number', min: 1, value: 90 },
        { name: 'networks', label: tr`Only from these networks (optional)`, type: 'lines', rows: 2, placeholder: '203.0.113.0/24', help: tr`One per line. A stolen token is then of no use elsewhere.` }],
    });
    if (t) { await reveal(tr`Your new token`, tr`Copy it now. It is not shown again.`, t.token); refresh(); }
  };
  return <Load of={() => get<Paged<APIToken>>(path)} on={[path]}>{r => <Panel title={tr`Active tokens`} note={tr`For scripts and the command line. A token acts for this account, limited to what you allow.`} actions={<Button icon="plus" onClick={make}>{tr`New token`}</Button>}>
    <Table name={tr`API tokens`} rows={r.items} none={<Empty icon="keys" title={tr`No tokens yet`}>{tr`Create one for a script or a scheduled job.`}</Empty>} cols={[[tr`Name`, t => <span className="name">{t.name}</span>], [tr`May`, t => <Lead note={t.networks?.length ? tr`Only from ${t.networks.join(comma)}` : undefined}><Scopes of={t.scopes} /></Lead>], [tr`Expires`, t => <When at={t.expires_at} />], [tr`Last used`, t => <Ago at={t.last_used_at} />],
      ['', t => <Button tone="danger" onClick={() => sureThen(tr`Revoke this token?`, tr`Programs that use “${t.name}” stop working.`, tr`Revoke`, () => api('DELETE', path + p`/${t.id}`), tr`The token was revoked.`)}>{tr`Revoke`}</Button>]]} /></Panel>}</Load>;
}

/** The parts of the account page. */
export const views: Record<string, { name: string; icon: IconName; lead?: string; show: (rest: string[]) => ReactNode }> = {
  account: { name: tr`Profile`, icon: 'account', lead: tr`Your name and how you can be reached.`, show: () => <Profile /> },
  signin: { name: tr`Sign-in and security`, icon: 'authentication', lead: tr`How you prove that it’s you.`, show: () => <SignIn /> },
  sessions: { name: tr`Sessions`, icon: 'sessions', lead: tr`Browsers and devices that are signed in to your account. End any you don’t recognize.`, show: () => <MySessions /> },
  access: { name: tr`Access`, icon: 'roles', lead: tr`What you may do, what you asked for, and who may act for you.`, show: rest => <Access ask={rest} /> },
  applications: { name: tr`Applications`, icon: 'apps', lead: tr`Where you can go with this account, and which applications you allowed to act for you.`, show: () => <><MyApplications /><Panel title={tr`Allowed to act for you`}><Consents /></Panel></> },
  tokens: { name: tr`API tokens`, icon: 'keys', show: () => <Tokens path="me/tokens" /> },
  activity: { name: tr`Activity`, icon: 'audit', lead: tr`What was done with your account.`, show: () => <Events path="me/activity" /> },
};
