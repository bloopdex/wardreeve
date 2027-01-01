// A small application: people sign in with Wardreeve, and Wardreeve decides who may see which document.
// Its settings come from the environment; see ../../README.md. Run: node example/app.ts
import express, { type Request, type Response } from 'express';
import { allows, Client, type Authenticated, type Identity, type Login } from '../src/index.ts'; // in your own project: 'wardreeve-client'

const env = (name: string) => process.env[name] ?? (() => { throw new Error(name + ' is not set'); })();
const address = env('APP_ADDRESS'); // http://localhost:8081
const wardreeve = new Client(env('WARDREEVE_ISSUER'), { clientID: env('WARDREEVE_CLIENT_ID'), clientSecret: env('WARDREEVE_CLIENT_SECRET'), audience: env('WARDREEVE_AUDIENCE') });

// Sessions and documents live in memory here; keep them in your database.
const sessions = new Map<string, { login?: Login; who?: Identity }>();
const documents = new Map<string, { title: string }>();

const app = express();
app.use(express.urlencoded({ extended: false }));

const cookie = (req: Request) => /(?:^|; )session=([\w-]+)/.exec(req.headers.cookie ?? '')?.[1] ?? '';
function newSession(res: Response, s: { login?: Login; who?: Identity }) {
  const id = crypto.randomUUID();
  sessions.set(id, s);
  res.cookie('session', id, { httpOnly: true, sameSite: 'lax', secure: address.startsWith('https:') });
}
const doc = (id: string) => ({ type: 'docs.document', id });

app.get('/', (req, res) => { res.type('text').send('Hello ' + (sessions.get(cookie(req))?.who?.preferred_username ?? 'stranger')); });

app.get('/login', async (_req, res) => {
  const { url, login } = await wardreeve.begin({ redirect: address + '/callback' });
  newSession(res, { login });
  res.redirect(303, url);
});

app.get('/callback', async (req, res) => {
  const id = cookie(req), login = sessions.get(id)?.login;
  sessions.delete(id);
  if (!login) return void res.status(400).send('Please start again.');
  try {
    const { identity } = await wardreeve.finish(login, new URL(req.url, address).searchParams);
    newSession(res, { who: identity }); // a new ID, so that nobody can prepare one
    res.redirect(303, '/');
  } catch (e) {
    console.error(e);
    res.status(403).send('You are not signed in.');
  }
});

app.get('/logout', (req, res) => {
  sessions.delete(cookie(req));
  res.redirect(303, wardreeve.signOutURL(address + '/'));
});

// Wardreeve says when a session ended elsewhere.
app.post('/signed-out', async (req, res) => {
  try {
    const { session, subject } = await wardreeve.signedOut(String(req.body.logout_token));
    for (const [id, s] of sessions) if (s.who && (session ? s.who.sid === session : s.who.sub === subject)) sessions.delete(id);
    res.set('Cache-Control', 'no-store').sendStatus(200);
  } catch {
    res.sendStatus(400);
  }
});

app.use('/documents', (req, res, next) => {
  res.locals['who'] = sessions.get(cookie(req))?.who;
  if (res.locals['who']) next(); else res.status(401).send('Please sign in.');
});

app.get('/documents', async (_req, res) => {
  const may = await wardreeve.listObjects({ principal: res.locals['who'].sub, action: 'read', resource: { type: 'docs.document' } });
  res.json([...documents].filter(([id]) => allows(may, doc(id))).map(([, d]) => d)); // where policies need attributes, ask check if it is undefined
});

app.post('/documents', async (req, res) => {
  const id = crypto.randomUUID();
  await wardreeve.write('docs', { add: [{ object: doc(id), relation: 'owner', subject: { type: 'user', id: res.locals['who'].sub } }] });
  documents.set(id, { title: String(req.body.title) });
  res.status(201).json({ id });
});

app.get('/documents/:id', async (req, res) => {
  const d = await wardreeve.check({ principal: res.locals['who'].sub, action: 'read', resource: doc(req.params.id) });
  if (!d.allowed) return void res.status(403).send(d.message ?? 'You may not see this.');
  res.json(documents.get(req.params.id) ?? null);
});

// The same for programs that bring an access token.
app.get('/api/documents/:id', wardreeve.authenticate(), wardreeve.authorize('read', (req: Authenticated & Request<{ id: string }>) => doc(req.params.id)), (req, res) => {
  res.json(documents.get(req.params.id) ?? null);
});

app.listen(Number(new URL(address).port), 'localhost', () => console.log('listening at ' + address));
