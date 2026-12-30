// For developers: from registering an application to a program that gets answers.
import { useState, type ReactNode } from 'react';
import { api, base, can, canAll, get, issuer, me, nameKey, p, technical, useData, wrong, type Paged } from './lib';
import type { App, Client, Names, Ref, TokenReport } from './types';
import { newClient } from './apps';
import { Named, Thing } from './names';
import { Button, Copyable, Empty, Facts, Form, Head, Json, Link, Load, Out, Panel, Row, Table, Tabs, Tag, Tags, Wait, When, docs } from './ui';

/** The programs of the examples directories, which are run in the tests; put in by build.mjs. */
declare const QUICKSTART: Record<Language, string>;
declare const VERSION: string;
type Language = 'go' | 'typescript' | 'python' | 'java';
const python = VERSION.replace(/-beta\./, 'b'), files = 'https://github.com/bloopdex/wardreeve/releases/download/v' + VERSION;
const languages: Record<Language, { name: string; needs: string; install: string; run: string; more: string }> = {
  typescript: { name: 'TypeScript', needs: 'Node.js 22, or another runtime with fetch and Web Crypto', install: `npm install ${files}/wardreeve-client-${VERSION}.tgz`, run: 'node quickstart.ts', more: 'sdk/typescript' },
  python: { name: 'Python', needs: 'Python 3.10', install: `pip install wardreeve-client==${python}`, run: 'python quickstart.py', more: 'sdk/python' },
  go: { name: 'Go', needs: 'Go 1.27', install: `go get github.com/bloopdex/wardreeve/client@v${VERSION}`, run: 'go run .', more: 'client' },
  java: { name: 'Java', needs: 'Java 17; Kotlin works too', install: `<dependency>\n  <groupId>io.github.bloopdex</groupId>\n  <artifactId>wardreeve-client</artifactId>\n  <version>${VERSION}</version>\n</dependency>`, run: 'java Quickstart.java', more: 'sdk/java' },
};
const source = 'https://github.com/bloopdex/wardreeve/tree/main/';

function Languages({ now, set }: { now: Language; set: (l: Language) => void }) {
  return <div className="choice" role="group" aria-label="Language">{(Object.keys(languages) as Language[]).map(l => <button key={l} type="button" aria-pressed={l === now} onClick={() => set(l)}>{languages[l].name}</button>)}</div>;
}

/** What a program needs to use a client, with this client's own values. */
export function Connect({ app, client: c }: { app: App; client: Client }) {
  const [language, set] = useState<Language>('typescript'), s = c.settings, secret = s.token_endpoint_auth_method.startsWith('client_secret');
  const people = s.grant_types.includes('authorization_code'), itself = s.grant_types.includes('client_credentials') && s.scopes.includes('authz.check');
  const env = [`WARDREEVE_ISSUER=${issuer}`, `WARDREEVE_CLIENT_ID=${c.client_id}`, secret && 'WARDREEVE_CLIENT_SECRET=the secret you were shown', `WARDREEVE_AUDIENCE=${app.audience}`, itself && `WARDREEVE_PERSON=${me().user.id}`].filter(Boolean).join('\n');
  const x = languages[language];
  return <Panel title="Connect your code" note="The settings and examples below carry the values of this client.">
    <h3>Settings</h3><Copyable label="Settings" text={env} />
    {itself && secret && <><h3>Ask for decisions</h3>
      <Languages now={language} set={set} />
      <Copyable label={'Installing for ' + x.name} text={x.install} />
      <Copyable label={'Example in ' + x.name} text={QUICKSTART[language].replaceAll(/\bdocs\b/g, app.slug)} />
      <p>Run it with <code>{x.run}</code>. It gives you, <strong>{me().user.username}</strong>, the document 1 and asks whether you may read it. {app.active_version ? <>It fits the model you start with in the studio; change the type and relation if yours are others.</> : <strong>First publish policies: until then every answer is no. </strong>}
        {!app.active_version && <Link to={['apps', app.slug, 'policies']}>To the policies</Link>}</p></>}
    {people && <><h3>Sign people in</h3><p>Any certified OpenID Connect library works: code flow with PKCE (<code>S256</code>). The client libraries do it with two calls, <code>begin</code> and <code>finish</code>; the complete example of each shows them in a small application.</p>
      <Row>{(Object.keys(languages) as Language[]).map(l => <Out key={l} href={source + languages[l].more + '/example'}>{languages[l].name + ' example'}</Out>)}</Row></>}
    <h3>Addresses</h3><Facts list={[['Issuer', <code>{issuer}</code>], ['Discovery', <a href={base + '/.well-known/openid-configuration'}>openid-configuration</a>], ['API', <a href={base + '/api/v1/openapi.json'}>openapi.json</a>]]} />
  </Panel>;
}

// ------------------------------------------------------------------ the portal

const parts: Record<string, [string, (rest: string[]) => ReactNode]> = {
  start: ['Quick start', ([app]) => <Start chosen={app} />], libraries: ['Libraries', () => <Libraries />], cli: ['Command line', () => <CommandLine />], api: ['API reference', () => <Reference />],
  tokens: ['Tokens', () => <TokensPart />], webhooks: ['Webhooks', () => <WebhooksPart />], errors: ['Errors', () => <Errors />], identifiers: ['Identifiers', () => <Identifiers />],
};
export function Developers([part = 'start', ...rest]: string[]) {
  return <><Head title="Developers" lead="Everything to connect an application to this organization, with its real addresses." />
    <Tabs now={part} list={Object.entries(parts).map(([k, [name]]) => [name, 'developers', k])} />{parts[part]?.[1](rest) ?? <Empty>There is no such part.</Empty>}</>;
}

const Step = ({ n, title, done, children }: { n: number; title: string; done?: boolean; children: ReactNode }) => <li className={done ? 'done' : undefined}><h2><span className="n" aria-hidden="true">{done ? '✓' : n}</span>{title}{done && <span className="sr"> (done)</span>}</h2><div>{children}</div></li>;

function Start({ chosen }: { chosen?: string }) {
  const q = useData(async () => {
    const apps = can('application:read') ? (await get<Paged<App>>('applications')).items.filter(a => a.slug !== 'cli') : [], app = apps.find(a => a.slug === chosen) ?? apps[0];
    return { apps, app, clients: app ? (await get<Paged<Client>>(p`applications/${app.id}/clients`)).items : [] };
  }, chosen);
  if (!q.data) return <Wait on={q} />;
  const { apps, app, clients } = q.data, client = clients.find(c => c.settings.scopes.includes('authz.check')) ?? clients[0];
  return <><ol className="steps">
    <Step n={1} title="Register your application" done={!!app}>
      {app ? <><p>{apps.length > 1 ? <>You are looking at <select aria-label="Application" value={app.slug} onChange={ev => { location.hash = '#developers/start/' + ev.target.value; }}>{apps.map(a => <option key={a.id} value={a.slug}>{a.name}</option>)}</select></> : <><strong>{app.name}</strong> is registered.</>}</p></>
        : <p>Give it a name and a short name such as <code>docs</code>. {canAll('tenant:applications.write') ? <Link to={['apps']}>To the applications</Link> : 'An administrator can do this for you.'}</p>}</Step>
    <Step n={2} title="Add a client" done={!!client}>{client ? <p><Link to={['apps', app!.slug, 'clients', client.client_id]}>{client.settings.client_name}</Link> connects it.</p>
      : <><p>A client is how your code proves who it is. For a website or a service with a server, take “Website with a server”.</p>{app && can('application:clients.write', 'application:' + app.id) && <Button tone="primary" onClick={() => newClient(app)}>New client</Button>}</>}</Step>
    <Step n={3} title="Say who may do what" done={!!app?.active_version}>{app?.active_version ? <p><Link to={['apps', app.slug, 'policies', app.active_version]}>{'Version ' + app.active_version}</Link> answers its questions.</p>
      : <p>The policy studio starts with a small model that works: documents with owners and viewers. Submit it, publish it, and change it later. {app && <Link to={['apps', app.slug, 'policies']}>To the policies</Link>}</p>}</Step>
    <Step n={4} title="Ask your first question">{app && client ? <Connect app={app} client={client} /> : <p>Once there is a client, the settings and a program for your language stand here.</p>}</Step>
    <Step n={5} title="Look at the answer">{app ? <p>Refusals appear under <Link to={['apps', app.slug, 'decisions']}>Decisions</Link>, and the <Link to={['explorer', 'check']}>explorer</Link> explains every answer.</p> : <p>The explorer explains every answer.</p>}</Step>
  </ol>
    <Panel title="Trying things out safely"><p>Use a separate tenant for tests: tenants share no people, keys, policies or relationships. On your own machine, the <Out href={docs + 'getting-started/README.md'}>development setup</Out> starts a server and its database with one command, and prints an invitation for the first administrator. Mail does not go to people there: a page on your machine shows it.</p></Panel></>;
}

function Libraries() {
  const [language, set] = useState<Language>('typescript'), x = languages[language];
  return <><Panel title="Client libraries" note={'Beta, like the server. Version ' + VERSION + ' is made and tested together with the server of the same version.'}>
    <Languages now={language} set={set} /><Facts list={[['Needs', x.needs], ['Source', <Out href={source + x.more}>{x.more}</Out>]]} />
    <h3>Install</h3><Copyable label="Installing" text={x.install} /><p className="small">Python comes from PyPI, Java from Maven Central, and Go from this repository. The TypeScript library is attached to each release; it is not in the npm registry yet.</p>
    <h3>First question</h3><Copyable label="Example" text={QUICKSTART[language]} /></Panel>
    <Panel title="What all of them do"><Table name="Features" rows={[['Decide', 'One question or up to 200 from one state; an error is never a yes'], ['List', 'Which objects may somebody act on, as a filter for your own query'], ['Relationships', 'Write and remove, with a revision that later questions can demand'], ['Sign-in', 'Code flow with PKCE, nonce and state; checks everything'], ['Tokens', 'Check access tokens on your own server; fetch and renew the client’s own'], ['Failures', 'Time limits, and repeated tries only for what is safe to repeat'], ['Tracing', 'The ID of your own request goes into the server’s log, and the ID in the answer finds what happened in the audit log; a hook hears of every request, for your metrics']]} cols={[['', r => <strong>{r[0]}</strong>], ['What it does', r => r[1]]]} />
      <p className="small">For other languages, use a certified OpenID Connect library, and the <a href={base + '/api/v1/openapi.json'}>OpenAPI document</a> or <Out href="https://openid.net/specs/authorization-api-1_0.html">AuthZEN</Out>.</p></Panel></>;
}

const CommandLine = () => <Panel title="Command line" note="The server, its administration, and a client for people and scripts are one program.">
  <h3>Sign in</h3><Copyable text={`wardreeve login ${issuer}`} /><p>It shows an address and a code; you allow it in the browser.</p>
  <h3>Connect a project</h3><Copyable text="wardreeve init docs" /><p>In the directory of your code: it makes the application, a client and a first policy that works, and writes the settings to <code>.env</code>.</p>
  <h3>In a pipeline</h3><Copyable text={`export WARDREEVE_ISSUER=${issuer}\nexport WARDREEVE_API_TOKEN=agt_…            # made under My account, API tokens\nwardreeve policy test docs ./policy          # exit code 3 if a scenario fails\nwardreeve policy push docs ./policy --activate`} />
  <h3>Ask</h3><Copyable text={`wardreeve check --explain ${me().user.id} read docs.document:1`} />
  <p><Out href={docs + 'cli/README.md'}>All commands</Out></p></Panel>;

type Operation = { method: string; path: string; summary: string; permission: string; scopes: string[] };
const Reference = () => <Load of={async () => {
  const doc = await get('openapi.json'), list: Operation[] = [];
  for (const [path, ops] of Object.entries<any>(doc.paths)) for (const [method, o] of Object.entries<any>(ops)) list.push({ method: method.toUpperCase(), path, summary: o.summary, permission: o['x-permission'] ?? '', scopes: o.security?.find((s: any) => s.token)?.token ?? [] });
  return list;
}}>{list => <Panel title="API reference" note={<>Everything this console does goes through these. Paths begin at <code>{issuer}</code>.</>}>
  <Copyable label="Example with curl" text={`curl -H "Authorization: Bearer $WARDREEVE_API_TOKEN" ${issuer}/api/v1/me`} />
  <Table name="Operations" rows={list} text={o => o.method + ' ' + o.path + ' ' + o.summary + ' ' + o.permission} cols={[['Operation', o => <><Tag tone={o.method === 'DELETE' ? 'bad' : o.method === 'GET' ? undefined : 'good'}>{o.method}</Tag><code>{o.path}</code></>], ['What it does', o => o.summary], ['Permission', o => o.permission && <code>{o.permission}</code>], ['Scope', o => <Tags of={o.scopes} />]]} />
  <p><a href={base + '/api/v1/openapi.json'}>The whole description</a> (OpenAPI) has every field; code can be generated from it. <Out href={docs + 'api/README.md'}>Rules that hold for all</Out></p></Panel>}</Load>;

function TokensPart() {
  const [r, show] = useState<TokenReport | null>(null);
  const time = (n?: number) => n && <When at={new Date(n * 1000).toISOString()} />;
  return <><Panel title="Look into a token" note="Access tokens and API tokens of this organization. The token is sent to this server, checked, and not kept. Never paste a token that is not yours to use.">
    <Form list={[{ name: 'token', label: 'Token', type: 'textarea', rows: 4, required: true }]} submit="Look" run={async v => show(await api('POST', 'tokens/inspect', { token: v.token.trim() }))} />
    <div aria-live="polite">{r && <>{r.active ? <p className="notice">This {r.kind === 'api_token' ? 'API token' : 'access token'} is valid now.</p> : <p className="error">This token is not valid here: it has expired, was revoked, belongs to another organization, or is no token.</p>}
      {r.active && <Facts list={[r.name && ['Name', r.name], ['Person or service', <Named of={{ type: 'user', id: (r.user_id ?? r.claims?.sub)! }} />], ['Scopes', <Tags of={r.scopes ?? r.claims?.scope.split(' ')} />], r.claims && ['For', <code>{r.claims.aud}</code>], r.claims && ['Client', <Named of={{ type: 'client', id: r.claims.client_id }} />], r.claims?.acr && ['Assurance', r.claims.acr], ['Ends', r.expires_at ? <When at={r.expires_at} /> : time(r.claims?.exp)]]} />}
      {r.claims && <Json of={r.claims} />}</>}</div></Panel>
    <Panel title="Kinds of tokens"><Table name="Kinds of tokens" rows={[
      ['Access token', 'Your application, for a person or for itself', 'Minutes', 'Signed (JWT, type at+jwt) for the audience of the application; check it with verify'], ['ID token', 'Your application, after signing somebody in', 'Once', 'Says who signed in. It is not for calling APIs'],
      ['Refresh token', 'Your server', 'Days, new after each use', 'Keep it on the server; using an old one twice ends the whole chain'], ['API token', 'Scripts and the command line', 'You choose', 'Begins with agt_. Carries the rights of its owner that you picked'],
    ]} cols={[['Kind', r => <strong>{r[0]}</strong>], ['Who holds it', r => r[1]], ['Lives', r => r[2]], ['Good to know', r => r[3]]]} />
      <h3>Scopes for the API</h3><Table name="Scopes" rows={[['authz.check', 'Ask for decisions about the application’s objects'], ['authz.write', 'Change the application’s relationships'], ['authz.sync', 'For an agent: copy what decisions need'], ['admin', 'Everything the person may do in the administration'], ['scim', 'Provision people and groups']]} cols={[['Scope', r => <code>{r[0]}</code>], ['Allows', r => r[1]]]} /></Panel></>;
}

/** Looking from an ID to the thing, and showing IDs everywhere. */
function Identifiers() {
  const on = technical.use(), [found, show] = useState<Ref[] | null>(null);
  const kinds = ['user', 'group', 'client', 'application', 'connection', 'webhook', 'review'];
  return <><Panel title="Technical view" note="The pages call people and things by their names. While you write or debug code you may want their IDs too: then they stand beside the names, and pages get a part with technical details. It lasts until you load the page again.">
    <label className="check"><input type="checkbox" checked={on} onChange={ev => technical.set(ev.target.checked)} /><span>Show identifiers and technical details</span></label></Panel>
    <Panel title="What is this ID?" note="For an ID that you found in a log or a message.">
      <Form list={[{ name: 'id', label: 'ID', required: true, placeholder: '0198c0de-0000-7000-8000-000000000001' }]} submit="Look" run={async v => {
        const m = /^([a-z_]+(?:\.[a-z][a-z0-9_]*)?):(.+)$/.exec(v.id), refs = m ? [{ type: m[1]!, id: m[2]! }] : kinds.map(type => ({ type, id: v.id })), { names } = await api<Names>('POST', 'names', { refs });
        const l = refs.filter(r => names[nameKey(r)]);
        if (!l.length) { show([]); throw wrong('Nothing that you may see has this ID.'); }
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
const WebhooksPart = () => <Panel title="Webhooks" note="Your server is told when something happens, such as user.created or role.assigned." actions={canAll('tenant:webhooks.write') && <Link to={['webhooks']}>Manage webhooks</Link>}>
  <h3>What arrives</h3><Copyable text={JSON.stringify({ id: '0197…', type: 'user.created', at: '2027-01-15T10:00:00Z', actor: 'user:…', target: 'user:…', outcome: 'ok', data: {} }, null, 2)} />
  <h3>Check the signature</h3><p>It follows <Out href="https://www.standardwebhooks.com/">Standard Webhooks</Out>, so its libraries work. By hand, in JavaScript:</p><Copyable label="Checking a signature" text={verify} />
  <h3>Rules</h3><ul><li>Answer with a 2xx status within 10 seconds; do slow work later.</li><li>An event can arrive twice, and out of order. Remember the IDs you have seen.</li><li>Otherwise it is tried 12 times over about two days. 400 and 410 end it at once.</li><li>Events hold IDs, no names or addresses.</li></ul></Panel>;

const problems: [number | string, string, string][] = [
  [400, 'invalid', 'The request does not fit: detail says where. Unknown fields are refused too.'], [401, 'invalid_token', 'The token is missing, has expired, or was revoked. The libraries fetch a new one by themselves.'],
  [403, 'forbidden', 'The person or service lacks a permission; detail names it.'], [403, 'insufficient_scope', 'The token was made without the scope this needs.'], [403, 'step_up_required', 'Sign in again, with the strength in required.'], [403, 'escalation', 'Nobody can give rights that they do not hold.'],
  [404, 'not_found', 'There is no such thing, or you may not know that there is.'], [409, 'taken', 'The name is in use.'], [409, 'separation_of_duties', 'The roles may not be held together.'], [409, 'last_owner', 'The last owner cannot be removed.'], [413, 'too_large', 'The request is over the limit.'],
  [422, 'policy_rejected', 'The policies do not compile, or a scenario fails; findings lists why.'], [429, 'too_many_attempts', 'Wait as long as Retry-After says.'], [503, 'unavailable', 'No decision or change was made. Treat it as a no, and try again.'],
];
const answers: [string, string][] = [
  ['no_match', 'Nothing allows it: no role, relationship or policy.'], ['forbidden', 'A policy or a denial forbids it.'], ['step_up_required', 'A stronger sign-in would allow it; send the person to sign in with acr_values.'], ['reauthentication_required', 'A fresh sign-in would allow it; use max_age.'],
  ['approval_required', 'Someone has to approve this operation first.'], ['no_active_policy', 'The application has not published policies.'], ['unknown_principal', 'There is no such person or service.'], ['unsupported_obligation', 'It is allowed under a condition that your code did not name in supports.'],
  ['invalid_input', 'Type, action or attributes do not fit the model.'], ['stale', 'The data is older than the min_revision you demanded.'], ['policy_error', 'A policy could not be evaluated, and that is never a yes.'],
];
const Errors = () => <><Panel title="Errors of the API" note={<>Answers follow <Out href="https://www.rfc-editor.org/rfc/rfc9457">RFC 9457</Out>. Decide by code; detail is for people. Each answer has an X-Request-Id: search the audit log for it.</>}>
  <Table name="Errors" rows={problems} text={r => r.join(' ')} cols={[['Status', r => r[0]], ['Code', r => <code>{r[1]}</code>], ['What it means', r => r[2]]]} /></Panel>
  <Panel title="Reasons of decisions" note="A refusal is no error: the answer has allowed false and one of these reasons."><Table name="Reasons" rows={answers} text={r => r.join(' ')} cols={[['Reason', r => <code>{r[0]}</code>], ['What it means', r => r[1]]]} /></Panel></>;
