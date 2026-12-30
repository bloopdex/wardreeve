// The console: who is here, which pages there are, and showing the one the address names.
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import './console.css';
import { Analysis, Assignments, RequestsPage, Reviews } from './access';
import { Applications } from './apps';
import { Developers } from './developers';
import { Explorer } from './explorer';
import { Icon, type IconName } from './icons';
import { base, busy, called, can, get, go, me, plain, technical, tenant, whoami, type Paged } from './lib';
import { Overview, Status } from './overview';
import { AllSessions, Groups, Services, Users } from './people';
import { Audit } from './audit';
import { Connections } from './providers';
import { Roles } from './roles';
import { Authentication, Keys, Organization, Tenants } from './settings';
import { Webhooks } from './webhooks';
import { Skip, Theme, useShell } from './shell';
import type { App, Group, RoleRow, User } from './types';
import { Button, Dialogs, Failure, Guard, Head, Toasts } from './ui';

type Page = { key: IconName; name: string; view: (rest: string[]) => ReactNode; may: () => boolean };
const page = (key: IconName, name: string, view: Page['view'], ...any: string[]): Page => ({ key, name, view, may: () => any.some(x => can(x)) });
const menu: [string, Page[]][] = [
  ['', [page('overview', 'Overview', () => <Overview />, 'tenant:read')]],
  ['Identity', [page('users', 'Users', Users, 'tenant:users.read'), page('groups', 'Groups', Groups, 'tenant:groups.read'), page('services', 'Service accounts', Services, 'tenant:users.read'), page('sessions', 'Sessions', () => <AllSessions />, 'tenant:users.read')]],
  ['Applications', [page('apps', 'Applications', Applications, 'application:read'), { key: 'developers', name: 'Developers', view: Developers, may: () => can('application:read') || can('tenant:read') }]],
  ['Authorization', [page('explorer', 'Explorer', Explorer, 'application:decisions.explain'), page('roles', 'Roles', Roles, 'tenant:read'), page('assignments', 'Assignments', Assignments, 'tenant:access.read'),
    page('requests', 'Requests', RequestsPage, 'tenant:requests.approve', 'application:requests.approve', 'group:requests.approve', 'tenant:access.read'), page('reviews', 'Reviews', Reviews, 'tenant:access.read', 'tenant:reviews.write'), page('analysis', 'Analysis', () => <Analysis />, 'tenant:access.read')]],
  ['Authentication', [page('authentication', 'Signing in', () => <Authentication />, 'tenant:read'), page('connections', 'Identity providers', Connections, 'tenant:connections.read'), page('keys', 'Signing keys', () => <Keys />, 'tenant:keys.read')]],
  ['Organization', [page('organization', 'Organization', () => <Organization />, 'tenant:read'), page('audit', 'Audit log', Audit, 'tenant:audit.read'), page('webhooks', 'Webhooks', Webhooks, 'tenant:webhooks.write'), page('status', 'Status', () => <Status />, 'tenant:read'),
    { key: 'tenants', name: 'Tenants', view: () => <Tenants />, may: () => me().tenant.slug === 'system' && can('tenant:read') }]],
];

/** The account page, which is not a part of the console. */
const mine = base + '/account/';
const Missing = () => <><Head title="Not found" /><p>There is no such page, or you may not see it.</p></>;

function Shell() {
  const [open, unfold] = useState(false), [finding, find] = useState(false), { place, address, error, main } = useShell(() => unfold(false)), who = whoami.use(), waiting = busy.use(), dev = technical.use();
  useEffect(() => {
    const key = (ev: KeyboardEvent) => { if ((ev.ctrlKey || ev.metaKey) && ev.key === 'k') { ev.preventDefault(); find(true); } };
    addEventListener('keydown', key);
    return () => removeEventListener('keydown', key);
  }, []);

  if (!who) return <main id="main" aria-busy={!error || undefined}>{error && <><h1>{tenant}</h1><Failure error={error} /></>}</main>;
  const seen = menu.map(([title, pages]) => [title, pages.filter(x => x.may())] as const).filter(([, pages]) => pages.length), pages = seen.flatMap(x => x[1]);
  const [name = '', ...rest] = place, now = name ? pages.find(x => x.key === name) : pages[0];
  if (!pages.length || name === 'account') { location.replace(mine + '#' + (name === 'account' ? rest : place).join('/')); return null; } // nothing to manage here
  return <>
    <Skip to={main} />
    <header id="top">
      <button id="menu" className="quiet" aria-expanded={open} aria-controls="nav" onClick={() => unfold(!open)}><Icon name="menu" />Menu</button>
      <a className="mark" href="#"><Logo /><span><strong>{tenant}</strong><small>Wardreeve</small></span></a>
      <button className="find" onClick={() => find(true)}><Icon name="search" /><span>Search or go to</span><kbd>Ctrl K</kbd></button>
      <span id="who">{dev && <Button tone="quiet" title="Identifiers are shown. Switch this off." onClick={() => technical.set(false)}>Technical view ×</Button>}<Theme /><a href={mine} title="Your account">{who.user.name || who.user.username}</a><Button tone="quiet" onClick={() => { location.href = base + '/oauth/logout'; }}>Sign out</Button></span>
    </header>
    <nav id="nav" aria-label="Sections" className={open ? 'open' : undefined}>{seen.map(([title, pages]) => <div key={title}>{title && <h2>{title}</h2>}<ul>{pages.map(x => <li key={x.key}><a href={'#' + x.key} aria-current={x === now ? 'page' : undefined}><Icon name={x.key} />{x.name}</a></li>)}</ul></div>)}</nav>
    <main id="main" ref={main} tabIndex={-1} aria-busy={waiting > 0 || undefined}><Guard key={address}><View of={now?.view ?? Missing} rest={rest} /></Guard></main>
    <Toasts /><Dialogs />{finding && <Finder pages={pages} close={() => find(false)} />}
  </>;
}
const View = ({ of, rest }: { of: (rest: string[]) => ReactNode; rest: string[] }) => <>{of(rest)}</>;

const Logo = () => <svg className="logo" viewBox="0 0 32 32" width="28" height="28" aria-hidden="true"><path d="M7 2h18a3 3 0 0 1 3 3v12.500C28 24 22.500 28 16 30 9.500 28 4 24 4 17.500V5a3 3 0 0 1 3-3z" /><path className="wards" d="M9 9h3.200v6.200h2.200V11h3.200v4.200h2.200V9H23v12.200h-5.400v-3h-3.200v3H9z" /></svg>;

// ------------------------------------------------------------------ search and go

type Hit = { key: string; name: string; note: string; icon: IconName; to: string[] };
function Finder({ pages, close }: { pages: Page[]; close: () => void }) {
  const box = useRef<HTMLDialogElement>(null), [q, ask] = useState(''), [things, meet] = useState<Hit[]>([]), [pick, choose] = useState(0);
  useEffect(() => { box.current!.showModal(); }, []);
  useEffect(() => {
    const search = q.trim(), fits = (s: string) => s.toLowerCase().includes(search.toLowerCase());
    if (search.length < 2) { meet([]); return; }
    let wanted = true;
    const look = <T,>(may: string, path: string, query: Record<string, string | number>, hit: (x: T) => Hit | false) => can(may) ? get<Paged<T>>(path, query).then(r => r.items.map(hit).filter(x => !!x).slice(0, 6), () => []) : [];
    const timer = setTimeout(async () => {
      const all = await Promise.all([look<User>('tenant:users.read', 'users', { search, limit: 6 }, u => ({ key: u.id, name: called(u), note: u.name || (u.kind === 'service' ? 'Service account' : 'Person'), icon: 'users', to: ['users', u.id] })),
        look<Group>('tenant:groups.read', 'groups', { search, limit: 6 }, g => ({ key: g.id, name: g.name, note: 'Group', icon: 'groups', to: ['groups', g.id] })),
        look<App>('application:read', 'applications', {}, a => fits(a.name + ' ' + a.slug) && { key: a.id, name: a.name, note: 'Application', icon: 'apps', to: ['apps', a.slug] }),
        look<RoleRow>('tenant:read', 'roles', {}, r => { const name = r.settings.title || plain(r.name); return fits(name + ' ' + r.name) && { key: 'role ' + r.name, name, note: 'Role', icon: 'roles', to: ['roles', r.name] }; })]);
      if (wanted) meet(all.flat());
    }, 150);
    return () => { wanted = false; clearTimeout(timer); };
  }, [q]);
  const words = q.toLowerCase().trim(), all: Hit[] = [...pages.map(x => ({ key: x.key, name: x.name, note: 'Page', icon: x.key, to: [x.key] }))];
  const hits = [...all.filter(x => x.name.toLowerCase().includes(words)), ...things], now = Math.min(pick, hits.length - 1);
  const take = (h?: Hit) => { if (h) { box.current!.close(); go(...h.to); } };
  return <dialog ref={box} className="finder" aria-label="Search or go to" onClose={close} onClick={ev => { if (ev.target === box.current) box.current.close(); }}>
    <input type="text" role="combobox" aria-label="A page, a person or a thing" aria-expanded="true" aria-controls="hits" aria-activedescendant={hits[now] ? 'hit' + now : undefined} aria-autocomplete="list" placeholder="A page, a person, a group, an application or a role" autoComplete="off" spellCheck={false} value={q} onChange={ev => { ask(ev.target.value); choose(0); }}
      onKeyDown={ev => { const step = { ArrowDown: 1, ArrowUp: -1 }[ev.key]; if (step) { ev.preventDefault(); choose((now + step + hits.length) % (hits.length || 1)); } else if (ev.key === 'Enter') { ev.preventDefault(); take(hits[now]); } }} />
    <ul id="hits" role="listbox" aria-label="Found">{hits.map((h, i) => <li key={h.key} id={'hit' + i} role="option" aria-selected={i === now} onClick={() => take(h)} onMouseMove={() => choose(i)}><Icon name={h.icon} /><span>{h.name}</span><small>{h.note}</small></li>)}</ul>
    {!hits.length && <p className="empty">Nothing is called that.</p>}
  </dialog>;
}

createRoot(document.getElementById('app')!, { onUncaughtError: console.error }).render(<Guard><Shell /></Guard>);
