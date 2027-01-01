// For developers: from registering an application to a program that gets answers.
import { useState, type ReactNode } from 'react';
import { api, base, can, canAll, get, issuer, me, nameKey, p, technical, useData, wrong, type Paged } from './lib';
import type { App, Client, Names, Ref, TokenReport } from './types';
import { Icon } from './icons';
import { Named, Thing } from './names';
import { newApplication, newClient } from './apps';
import { Button, Copyable, Empty, Facts, Form, Go, Head, Json, Link, Load, Out, Panel, Row, Segments, Table, Tags, Wait, When, docs } from './ui';
import { tr } from './i18n.ts';

/** The programs of the examples directories, which are run in the tests; put in by build.mjs. */
declare const QUICKSTART: Record<Language, string>;
declare const VERSION: string;
type Language = 'go' | 'typescript' | 'python' | 'java' | 'csharp' | 'php';
const python = VERSION.replace(/-beta\./, 'b'), files = 'https://github.com/bloopdex/wardreeve/releases/download/v' + VERSION;
const languages: Record<Language, { name: string; needs: string; install: string; run: string; more: string }> = {
  typescript: { name: 'TypeScript', needs: tr`Node.js 22, or another runtime with fetch and Web Crypto`, install: `npm install ${files}/wardreeve-client-${VERSION}.tgz`, run: 'node quickstart.ts', more: 'sdk/typescript' },
  python: { name: 'Python', needs: 'Python 3.10', install: `pip install wardreeve-client==${python}`, run: 'python quickstart.py', more: 'sdk/python' },
  go: { name: 'Go', needs: 'Go 1.27', install: `go get github.com/bloopdex/wardreeve/client@v${VERSION}`, run: 'go run .', more: 'client' },
  java: { name: 'Java', needs: tr`Java 17; Kotlin works too`, install: `<dependency>\n  <groupId>io.github.bloopdex</groupId>\n  <artifactId>wardreeve-client</artifactId>\n  <version>${VERSION}</version>\n</dependency>`, run: 'java Quickstart.java', more: 'sdk/java' },
  csharp: { name: 'C#', needs: '.NET 10', install: `curl -LO ${files}/Wardreeve.Client.${VERSION}.nupkg\ndotnet nuget add source "$PWD" --name wardreeve`, run: 'dotnet run quickstart.cs', more: 'sdk/dotnet' },
  php: { name: 'PHP', needs: 'PHP 8.3', install: `curl -L --create-dirs --output-dir packages -O ${files}/wardreeve-client-php-${VERSION}.zip\ncomposer config repositories.wardreeve artifact packages\ncomposer require bloopdex/wardreeve-client:${VERSION}`, run: 'php quickstart.php', more: 'sdk/php' },
};
const source = 'https://github.com/bloopdex/wardreeve/tree/main/';

const Languages = ({ now, set }: { now: Language; set: (l: Language) => void }) => <Segments label={tr`Language`} now={now} set={l => set(l as Language)} list={(Object.keys(languages) as Language[]).map(l => [l, languages[l].name])} />;

/** What a program needs to use a client, with this client's own values. */
export function Connect({ app, client: c }: { app: App; client: Client }) {
  const [language, set] = useState<Language>('typescript'), s = c.settings, secret = s.token_endpoint_auth_method.startsWith('client_secret');
  const people = s.grant_types.includes('authorization_code'), itself = s.grant_types.includes('client_credentials') && s.scopes.includes('authz.check');
  const env = [`WARDREEVE_ISSUER=${issuer}`, `WARDREEVE_CLIENT_ID=${c.client_id}`, secret && tr`WARDREEVE_CLIENT_SECRET=the secret you were shown`, `WARDREEVE_AUDIENCE=${app.audience}`, itself && `WARDREEVE_PERSON=${me().user.id}`].filter(Boolean).join('\n');
  const x = languages[language];
  return <div className="aside"><div>
    <Panel title={tr`Environment`} note={tr`The settings your code needs, with the values of this client.`}><Copyable title=".env" text={env} /></Panel>
    {itself && secret && <Panel title={tr`Check access`} note={tr`A complete program that asks for a decision.`} actions={<Languages now={language} set={set} />}>
      <Copyable title={tr`Install for ${x.name}`} text={x.install} />
      <Copyable title={tr`Example in ${x.name}`} text={QUICKSTART[language].replaceAll(/\bdocs\b/g, app.slug)} />
      <p>{tr`Run it with ${<code>{x.run}</code>}. It gives you, ${<strong>{me().user.username}</strong>}, the document 1 and asks whether you may read it. ${app.active_version ? <>{tr`It fits the model you start with in the studio; change the type and relation if yours differ.`}</> : <><strong>{tr`Publish policies first: until then every answer is no.`}</strong> <Link to={['apps', app.slug, 'policies']}>{tr`Write policies`}</Link></>}`}</p></Panel>}
    {people && <Panel title={tr`Sign people in`} note={tr`With the authorization code flow and PKCE.`}><p>{tr`Any certified OpenID Connect library works. The client libraries do it with two calls, ${<code>begin</code>} and ${<code>finish</code>}; each has a complete example:`}</p>
      <Row>{(Object.keys(languages) as Language[]).map(l => <Out key={l} href={source + languages[l].more + '/example'}>{tr`${languages[l].name} example`}</Out>)}</Row></Panel>}
  </div><div><Panel title={tr`Endpoints`}><Facts list={[[tr`Issuer`, <Copyable line label={tr`Issuer`} text={issuer} />], [tr`Audience`, <Copyable line label={tr`Audience`} text={app.audience} />], [tr`Discovery`, <a href={base + '/.well-known/openid-configuration'}>openid-configuration</a>], [tr`API description`, <a href={base + '/api/v1/openapi.json'}>openapi.json</a>]]} /></Panel></div></div>;
}

// ------------------------------------------------------------------ the portal

const parts: Record<string, [string, (rest: string[]) => ReactNode]> = {
  start: [tr`Quickstart`, ([app]) => <Start chosen={app} />], libraries: [tr`Libraries`, () => <Libraries />], cli: [tr`Command line`, () => <CommandLine />], api: [tr`API reference`, () => <Reference />],
  tokens: [tr`Token inspector`, () => <TokensPart />], webhooks: [tr`Webhooks`, () => <WebhooksPart />], errors: [tr`Errors`, () => <Errors />], identifiers: [tr`ID lookup`, () => <Identifiers />],
};
export function Developers([part = 'start', ...rest]: string[]) {
  return <><Head title={tr`Developers`} lead={tr`Everything you need to connect an application, with the real addresses of this organization.`} tabs={{ now: part, list: Object.entries(parts).map(([k, [name]]) => [name, 'developers', k]) }}><a className="button" href={docs} target="_blank" rel="noreferrer">{tr`Documentation`}</a></Head>
    {parts[part]?.[1](rest) ?? <Empty icon="search" title={tr`There is nothing at this address`} />}</>;
}

const Step = ({ n, title, done, children }: { n: number; title: string; done?: boolean; children: ReactNode }) => <li className={done ? 'done' : undefined}><h2><span className="n" aria-hidden="true">{done ? '✓' : n}</span>{title}{done && <span className="sr">{' '}{tr`(done)`}</span>}</h2><div>{children}</div></li>;

function Start({ chosen }: { chosen?: string }) {
  const q = useData(async () => {
    const apps = can('application:read') ? (await get<Paged<App>>('applications')).items.filter(a => a.slug !== 'cli') : [], app = apps.find(a => a.slug === chosen) ?? apps[0];
    return { apps, app, clients: app ? (await get<Paged<Client>>(p`applications/${app.id}/clients`)).items : [] };
  }, chosen);
  if (!q.data) return <Wait on={q} />;
  const { apps, app, clients } = q.data, client = clients.find(c => c.settings.scopes.includes('authz.check')) ?? clients[0];
  return <><ol className="steps">
    <Step n={1} title={tr`Create an application`} done={!!app}>
      {app ? <><p>{apps.length > 1 ? <>{tr`Showing`}{' '}<select aria-label={tr`Application`} value={app.slug} onChange={ev => { location.hash = '#developers/start/' + ev.target.value; }}>{apps.map(a => <option key={a.id} value={a.slug}>{a.name}</option>)}</select></> : <>{tr`${<strong>{app.name}</strong>} is registered.`}</>}</p></>
        : <p>{tr`Give it a name and a short name such as ${<code>docs</code>}.`}{' '}{!canAll('tenant:applications.write') && tr`An administrator can do this for you.`}</p>}{!app && canAll('tenant:applications.write') && <Button tone="primary" onClick={newApplication}>{tr`Create application`}</Button>}</Step>
    <Step n={2} title={tr`Add a client`} done={!!client}>{client ? <p>{tr`${<Link to={['apps', app!.slug, 'clients', client.client_id]}>{client.settings.client_name}</Link>} connects it.`}</p>
      : <><p>{tr`A client is how your code proves who it is. For a website or a service with a server, choose “Website with a server”.`}</p>{app && can('application:clients.write', 'application:' + app.id) && <Button tone="primary" onClick={() => newClient(app)}>{tr`Add client`}</Button>}</>}</Step>
    <Step n={3} title={tr`Publish policies`} done={!!app?.active_version}>{app?.active_version ? <p>{tr`${<Link to={['apps', app.slug, 'policies', app.active_version]}>{tr`Version ${app.active_version}`}</Link>} is active.`}</p>
      : <p>{tr`They say who may do what. The policy studio starts with a small model that works: documents with owners and viewers.`}{' '}{app && <Link to={['apps', app.slug, 'policies']}>{tr`Write policies`}</Link>}</p>}</Step>
    <Step n={4} title={tr`Check access from your code`}>{app && client ? <Connect app={app} client={client} /> : <p>{tr`Once there is a client, its settings and an example for your language appear here.`}</p>}</Step>
    <Step n={5} title={tr`See what was decided`}>{app ? <p>{tr`Denied requests appear under ${<Link to={['apps', app.slug, 'decisions']}>{tr`Decisions`}</Link>}, and the ${<Link to={['explorer', 'check']}>{tr`access explorer`}</Link>} explains every answer.`}</p> : <p>{tr`The access explorer explains every answer.`}</p>}</Step>
  </ol>
    <Panel title={tr`A place to test`}><p>{tr`Use a separate tenant for tests: tenants share no people, keys, policies or relationships. On your own machine, the ${<Out href={docs + 'getting-started/README.md'}>{tr`development setup`}</Out>} starts a server and its database with one command, and prints an invitation for the first administrator. Mail does not go to people there: a page on your machine shows it.`}</p></Panel></>;
}

function Libraries() {
  const [language, set] = useState<Language>('typescript'), x = languages[language];
  return <><Panel title={tr`Client libraries`} note={tr`Beta, like the server. Version ${VERSION} is built and tested together with the server of the same version.`} actions={<Languages now={language} set={set} />}>
    <Facts list={[[tr`Needs`, x.needs], [tr`Source`, <Out href={source + x.more}>{x.more}</Out>]]} />
    <Copyable title={tr`Install`} text={x.install} /><p className="small">{tr`Python comes from PyPI, Java from Maven Central, and Go from this repository. The TypeScript library is attached to each release; it is not in the npm registry yet.`}</p>
    <Copyable title={tr`First request in ${x.name}`} text={QUICKSTART[language]} /></Panel>
    <Panel title={tr`What all of them do`}><Table name={tr`Features`} rows={[[tr`Decide`, tr`One request or up to 200 against the same state; an error never allows`], [tr`List`, tr`The objects a person can act on, as a filter for your own query`], [tr`Relationships`, tr`Write and remove, with a revision that later requests can ask for`], [tr`Sign-in`, tr`Code flow with PKCE, nonce and state; checks everything`], [tr`Tokens`, tr`Check access tokens on your own server; fetch and renew the client’s own`], [tr`Failures`, tr`Time limits, and repeated tries only for what is safe to repeat`], [tr`Tracing`, tr`The ID of your own request goes into the server’s log, and the ID in the answer finds what happened in the audit log; a hook hears of every request, for your metrics`]]} cols={[[tr`Feature`, r => <strong>{r[0]}</strong>], [tr`What it does`, r => r[1]]]} />
      <p className="small">{tr`For other languages, use a certified OpenID Connect library, and the ${<a href={base + '/api/v1/openapi.json'}>{tr`OpenAPI document`}</a>} or ${<Out href="https://openid.net/specs/authorization-api-1_0.html">{tr`AuthZEN`}</Out>}.`}</p></Panel></>;
}

const CommandLine = () => <Panel title={tr`Command line`} note={tr`The server, its administration, and a client for people and scripts are one program.`}>
  <h3>{tr`Sign in`}</h3><Copyable text={`wardreeve login ${issuer}`} /><p>{tr`It shows an address and a code; you confirm it in the browser.`}</p>
  <h3>{tr`Connect a project`}</h3><Copyable text={'wardreeve init docs'} /><p>{tr`In the directory of your code: it creates the application, a client and a first policy that works, and writes the settings to ${<code>.env</code>}.`}</p>
  <h3>{tr`In a pipeline`}</h3><Copyable text={`export WARDREEVE_ISSUER=${issuer}\nexport WARDREEVE_API_TOKEN=agt_…            # created under Your account, API tokens\nwardreeve policy test docs ./policy          # exit code 3 if a scenario fails\nwardreeve policy push docs ./policy --activate`} />
  <h3>{tr`Check access`}</h3><Copyable text={`wardreeve check --explain ${me().user.id} read docs.document:1`} />
  <p><Out href={docs + 'cli/README.md'}>{tr`All commands`}</Out></p></Panel>;

type Operation = { method: string; path: string; summary: string; permission: string; scopes: string[] };
/** What belongs together, by the first part of the path. */
const areas: [string, string[]][] = [[tr`Decisions`, ['check', 'authzen', 'list-objects', 'list-subjects', 'simulate', 'graph']], [tr`Applications`, ['applications']], [tr`Users and sessions`, ['users', 'sessions']], [tr`Groups`, ['groups']],
  [tr`Roles and access`, ['roles', 'permissions', 'assignments', 'sod-rules', 'requests', 'reviews', 'delegations', 'analysis']], [tr`Providers and keys`, ['connections', 'keys']], [tr`Webhooks`, ['webhooks', 'deliveries', 'events']],
  [tr`Organization`, ['tenant', 'tenants', 'domains', 'overview', 'status', 'audit', 'export']], [tr`Your own account`, ['me', 'tokens', 'names']], [tr`Sign-in pages of your own`, ['login']]];
const areaOf = (o: Operation) => areas.find(([, l]) => l.includes(o.path.split('/')[3]!))?.[0] ?? tr`Other`;
async function operations() {
  const doc = await get('openapi.json'), list: Operation[] = [];
  for (const [path, ops] of Object.entries<any>(doc.paths)) for (const [method, o] of Object.entries<any>(ops)) list.push({ method: method.toUpperCase(), path, summary: o.summary, permission: o['x-permission'] ?? '', scopes: o.security?.find((s: any) => s.token)?.token ?? [] });
  return list;
}
function Reference() {
  const [q, look] = useState(''), wanted = q.trim().toLowerCase();
  return <Panel title={tr`API reference`} note={<>{tr`Everything in this console uses this API. Paths begin at ${<code>{issuer}</code>}.`}</>} actions={<a className="button" href={base + '/api/v1/openapi.json'}><Icon name="download" />{tr`OpenAPI`}</a>}>
    <Copyable label={tr`Example with curl`} text={`curl -H "Authorization: Bearer $WARDREEVE_API_TOKEN" ${issuer}/api/v1/me`} />
    <div className="toolbar"><div className="find-in" role="search"><Icon name="search" /><input type="search" aria-label={tr`Search operations`} placeholder={tr`Search operations`} value={q} onChange={ev => look(ev.target.value)} /></div></div>
    <Load of={operations}>{all => { const list = all.filter(o => (o.method + ' ' + o.path + ' ' + o.summary + ' ' + o.permission).toLowerCase().includes(wanted));
      return list.length ? <div className="area-list">{[...areas.map(a => a[0]), tr`Other`].map(a => { const l = list.filter(o => areaOf(o) === a); return l.length > 0 && <details key={a + !!wanted} className="choices" open={!!wanted || a === tr`Decisions`}><summary>{a}<span className="small">{l.length}</span></summary>
        <ul>{l.map(o => <li key={o.method + o.path} className="operation"><p><span className={'method ' + o.method.toLowerCase()}>{o.method}</span> <code>{o.path}</code></p><p className="small">{o.summary}</p>{(o.permission || o.scopes.length > 0) && <p className="small">{o.permission && <>{tr`Permission: ${o.permission.includes(' ') ? o.permission : <code>{o.permission}</code>}`}</>}{o.permission && o.scopes.length > 0 && ' · '}{o.scopes.length > 0 && <>{tr`Token scope: ${<code>{o.scopes.join(', ')}</code>}`}</>}</p>}</li>)}</ul></details>; })}</div> : <Empty icon="search" title={tr`No operation matches`} />; }}</Load>
    <p className="below-it">{tr`${<a href={base + '/api/v1/openapi.json'}>{tr`The OpenAPI description`}</a>} has every field, and code can be generated from it. ${<Out href={docs + 'api/README.md'}>{tr`Conventions of the API`}</Out>}`}</p></Panel>;
}

function TokensPart() {
  const [r, show] = useState<TokenReport | null>(null);
  const time = (n?: number) => n && <When at={new Date(n * 1000).toISOString()} />;
  return <><Panel title={tr`Inspect a token`} note={tr`For access tokens and API tokens of this organization. The token is sent to this server, checked, and not kept. Never paste a token that is not yours to use.`}>
    <Form list={[{ name: 'token', label: tr`Token`, type: 'textarea', rows: 4, required: true }]} submit={tr`Inspect`} run={async v => show(await api('POST', 'tokens/inspect', { token: v.token.trim() }))} />
    <div aria-live="polite">{r && <>{r.active ? <p className="notice">{tr`This ${r.kind === 'api_token' ? tr`API token` : tr`access token`} is valid.`}</p> : <p className="error">{tr`This token is not valid here: it has expired, was revoked, belongs to another organization, or is no token.`}</p>}
      {r.active && <Facts list={[r.name && [tr`Name`, r.name], [tr`Person or service`, <Named of={{ type: 'user', id: (r.user_id ?? r.claims?.sub)! }} />], [tr`Scopes`, <Tags of={r.scopes ?? r.claims?.scope.split(' ')} />], r.claims && [tr`Audience`, <code>{r.claims.aud}</code>], r.claims && [tr`Client`, <Named of={{ type: 'client', id: r.claims.client_id }} />], r.claims?.acr && [tr`Assurance`, r.claims.acr], [tr`Expires`, r.expires_at ? <When at={r.expires_at} /> : time(r.claims?.exp)]]} />}
      {r.claims && <><h3>{tr`Claims`}</h3><Json of={r.claims} /></>}</>}</div></Panel>
    <Panel title={tr`Kinds of tokens`}><Table name={tr`Kinds of tokens`} rows={[
      [tr`Access token`, tr`Your application, for a person or for itself`, tr`Minutes`, tr`Signed (JWT, type at+jwt) for the audience of the application; check it with verify`], [tr`ID token`, tr`Your application, after signing somebody in`, tr`Once`, tr`Says who signed in. It is not for calling APIs`],
      [tr`Refresh token`, tr`Your server`, tr`Days, new after each use`, tr`Keep it on the server; using an old one twice ends the whole chain`], [tr`API token`, tr`Scripts and the command line`, tr`You choose`, tr`Begins with agt_. Carries the rights of its owner that you picked`],
    ]} cols={[[tr`Kind`, r => <strong>{r[0]}</strong>], [tr`Held by`, r => r[1]], [tr`Lifetime`, r => r[2]], [tr`Notes`, r => r[3]]]} />
      <h3>{tr`Scopes for the API`}</h3><Table name={tr`Scopes`} rows={[['authz.check', tr`Ask for decisions about the application’s objects`], ['authz.write', tr`Change the application’s relationships`], ['authz.sync', tr`For an agent: copy what decisions need`], ['admin', tr`Everything the person may do in the administration`], ['scim', tr`Provision people and groups`]]} cols={[[tr`Scope`, r => <code>{r[0]}</code>], [tr`Allows`, r => r[1]]]} /></Panel></>;
}

/** Looking from an ID to the thing, and showing IDs everywhere. */
function Identifiers() {
  const on = technical.use(), [found, show] = useState<Ref[] | null>(null);
  const kinds = ['user', 'group', 'client', 'application', 'connection', 'webhook', 'review'];
  return <><Panel title={tr`Technical details`} note={tr`The console shows names, not identifiers. While you write or debug code you can show IDs beside the names, and raw data on every page. It lasts until you reload.`}>
    <label className="check"><input type="checkbox" checked={on} onChange={ev => technical.set(ev.target.checked)} /><span>{tr`Show identifiers and raw data`}</span></label></Panel>
    <Panel title={tr`Find what an ID belongs to`} note={tr`For an ID from a log or a message.`}>
      <Form list={[{ name: 'id', label: 'ID', required: true, placeholder: '0198c0de-0000-7000-8000-000000000001' }]} submit={tr`Look up`} run={async v => {
        const m = /^([a-z_]+(?:\.[a-z][a-z0-9_]*)?):(.+)$/.exec(v.id), refs = m ? [{ type: m[1]!, id: m[2]! }] : kinds.map(type => ({ type, id: v.id })), { names } = await api<Names>('POST', 'names', { refs });
        const l = refs.filter(r => names[nameKey(r)]);
        if (!l.length) { show([]); throw wrong(tr`Nothing that you may see has this ID.`); }
        show(m ? l : l.filter((r, i) => i === l.findIndex(x => nameKey(x) === nameKey(r))));
      }} />
      <div aria-live="polite">{found && found.length > 0 && <ul>{found.map(r => <li key={r.type}><Thing of={r} /></li>)}</ul>}</div></Panel></>;
}

const verify = `import { createHmac, timingSafeEqual } from 'node:crypto';

// body is the raw text of the request, before any parsing.
export function genuine(headers, body, secret) {
  const id = headers['webhook-id'], at = headers['webhook-timestamp'];
  if (Math.abs(Date.now() / 1000 - Number(at)) > 300) return false;
  const key = Buffer.from(secret.replace(/^whsec_/, ''), 'base64');
  const want = createHmac('sha256', key).update(id + '.' + at + '.' + body).digest();
  return headers['webhook-signature'].split(' ').some(s => {
    const got = Buffer.from(s.replace(/^v1,/, ''), 'base64');
    return got.length === want.length && timingSafeEqual(got, want);
  });
}`;
const WebhooksPart = () => <Panel title={tr`Receive webhooks`} note={tr`Your server is told when something happens, such as user.created or role.assigned.`} actions={canAll('tenant:webhooks.write') && <Go to={['webhooks']}>{tr`Manage webhooks`}</Go>}>
  <h3>{tr`The message`}</h3><Copyable text={JSON.stringify({ id: '0197…', type: 'user.created', at: '2027-01-15T10:00:00Z', actor: 'user:…', target: 'user:…', outcome: 'ok', data: {} }, null, 2)} />
  <h3>{tr`Verify the signature`}</h3><p>{tr`It follows ${<Out href="https://www.standardwebhooks.com/">{tr`Standard Webhooks`}</Out>}, so its libraries work. By hand, in JavaScript:`}</p><Copyable title="verify.js" text={verify} />
  <h3>{tr`Rules`}</h3><ul><li>{tr`Answer with a 2xx status within 10 seconds; do slow work later.`}</li><li>{tr`An event can arrive twice, and out of order. Remember the IDs you have seen.`}</li><li>{tr`Otherwise it is tried 12 times over about two days. 400 and 410 end it at once.`}</li><li>{tr`Events hold IDs, no names or addresses.`}</li></ul></Panel>;

const problems: [number | string, string, string][] = [
  [400, 'invalid', tr`The request does not fit: detail says where. Unknown fields are refused too.`], [401, 'invalid_token', tr`The token is missing, has expired, or was revoked. The libraries fetch a new one by themselves.`],
  [403, 'forbidden', tr`The person or service lacks a permission; detail names it.`], [403, 'insufficient_scope', tr`The token was made without the scope this needs.`], [403, 'step_up_required', tr`Sign in again, with the strength in required.`], [403, 'escalation', tr`Nobody can give rights that they do not hold.`],
  [404, 'not_found', tr`There is no such thing, or you may not know that there is.`], [409, 'taken', tr`The name is in use.`], [409, 'separation_of_duties', tr`The roles may not be held together.`], [409, 'last_owner', tr`The last owner cannot be removed.`], [413, 'too_large', tr`The request is over the limit.`],
  [422, 'policy_rejected', tr`The policies do not compile, or a scenario fails; findings lists why.`], [429, 'too_many_attempts', tr`Wait as long as Retry-After says.`], [503, 'unavailable', tr`No decision or change was made. Treat it as denied, and try again.`],
];
const answers: [string, string][] = [
  ['no_match', tr`Nothing allows it: no role, relationship or policy.`], ['forbidden', tr`A policy or a denial forbids it.`], ['step_up_required', tr`A stronger sign-in would allow it; send the person to sign in with acr_values.`], ['reauthentication_required', tr`A fresh sign-in would allow it; use max_age.`],
  ['approval_required', tr`Someone has to approve this operation first.`], ['no_active_policy', tr`The application has not published policies.`], ['unknown_principal', tr`There is no such person or service.`], ['unsupported_obligation', tr`It is allowed under a condition that your code did not name in supports.`],
  ['invalid_input', tr`Type, action or attributes do not fit the model.`], ['stale', tr`The data is older than the min_revision you demanded.`], ['policy_error', tr`A policy could not be evaluated, so access is not given.`],
];
const Errors = () => <><Panel title={tr`Errors of the API`} note={<>{tr`Answers follow ${<Out href="https://www.rfc-editor.org/rfc/rfc9457">{tr`RFC 9457`}</Out>}. Decide by code; detail is for people. Each answer has an X-Request-Id: search the audit log for it.`}</>}>
  <Table name={tr`Errors`} rows={problems} text={r => r.join(' ')} cols={[[tr`Status`, r => r[0]], [tr`Code`, r => <code>{r[1]}</code>], [tr`What it means`, r => r[2]]]} /></Panel>
  <Panel title={tr`Reasons of decisions`} note={tr`A denied request is not an error: the response has allowed: false and one of these reasons.`}><Table name={tr`Reasons`} rows={answers} text={r => r.join(' ')} cols={[[tr`Reason`, r => <code>{r[0]}</code>], [tr`What it means`, r => r[1]]]} /></Panel></>;
