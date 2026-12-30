// The console: who is here, which pages there are, and showing the one the address names.
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import './console.css';
import { Account } from './account';
import { Analysis, Assignments, RequestsPage, Reviews, Roles } from './access';
import { Applications } from './apps';
import { Developers } from './developers';
import { Explorer } from './explorer';
import { Icon, type IconName } from './icons';
import { base, busy, can, get, go, me, refresh, rounds, route, tenant, unsaved, whoami, type Paged } from './lib';
import { Overview, Status } from './overview';
import { AllSessions, Groups, Services, Users } from './people';
import { Audit, Authentication, Connections, Keys, Organization, Tenants, Webhooks } from './settings';
import type { Me, User } from './types';
import { Button, Dialogs, Failure, Guard, Head, Toasts } from './ui';

type Page = { key: IconName; name: string; view: (rest: string[]) => ReactNode; may: () => boolean };
const page = (key: IconName, name: string, view: Page['view'], ...any: string[]): Page => ({ key, name, view, may: () => any.some(x => can(x)) });
const menu: [string, Page[]][] = [
  ['', [page('overview', 'Overview', () => <Overview />, 'tenant:read')]],
  ['Identity', [page('users', 'Users', Users, 'tenant:users.read'), page('groups', 'Groups', Groups, 'tenant:groups.read'), page('services', 'Service accounts', Services, 'tenant:users.read'), page('sessions', 'Sessions', () => <AllSessions />, 'tenant:users.read')]],
  ['Applications', [page('apps', 'Applications', Applications, 'application:read'), { key: 'developers', name: 'Developers', view: Developers, may: () => can('application:read') || can('tenant:read') }]],
  ['Authorization', [page('explorer', 'Explorer', Explorer, 'application:decisions.explain'), page('roles', 'Roles', () => <Roles />, 'tenant:read'), page('assignments', 'Assignments', Assignments, 'tenant:access.read'),
    page('requests', 'Requests', RequestsPage, 'tenant:requests.approve', 'application:requests.approve', 'group:requests.approve', 'tenant:access.read'), page('reviews', 'Reviews', Reviews, 'tenant:access.read', 'tenant:reviews.write'), page('analysis', 'Analysis', () => <Analysis />, 'tenant:access.read')]],
  ['Authentication', [page('authentication', 'Signing in', () => <Authentication />, 'tenant:read'), page('connections', 'Identity providers', () => <Connections />, 'tenant:connections.read'), page('keys', 'Signing keys', () => <Keys />, 'tenant:keys.read')]],
  ['Organization', [page('organization', 'Organization', () => <Organization />, 'tenant:read'), page('audit', 'Audit log', Audit, 'tenant:audit.read'), page('webhooks', 'Webhooks', () => <Webhooks />, 'tenant:webhooks.write'), page('status', 'Status', () => <Status />, 'tenant:read'),
    { key: 'tenants', name: 'Tenants', view: () => <Tenants />, may: () => me().tenant.slug === 'system' && can('tenant:read') }]],
];

const Missing = () => <><Head title="Not found" /><p>There is no such page, or you may not see it.</p></>;

function Shell() {
  const who = whoami.use(), waiting = busy.use(), [place, move] = useState(route), [error, fail] = useState<Error>(), [open, unfold] = useState(false), [finding, find] = useState(false);
  const main = useRef<HTMLElement>(null), first = useRef(true), round = rounds.use(), address = place.join('/');
  useEffect(() => {
    // Also when the same address is chosen again: then its data is loaded anew.
    let shown = location.hash;
    const go = async () => {
      const wanted = location.hash;
      if (unsaved.ask && wanted !== shown) {
        history.replaceState(null, '', shown || '#');
        if (await unsaved.ask()) { delete unsaved.ask; location.hash = wanted; }
        return;
      }
      shown = wanted;
      const to = route();
      move(old => { if (old.join('/') === to.join('/')) refresh(); return to; });
    };
    const key = (ev: KeyboardEvent) => { if ((ev.ctrlKey || ev.metaKey) && ev.key === 'k') { ev.preventDefault(); find(true); } };
    addEventListener('hashchange', go);
    addEventListener('keydown', key);
    return () => { removeEventListener('hashchange', go); removeEventListener('keydown', key); };
  }, []);
  // Rights and sign-in methods can have changed.
  useEffect(() => {
    busy.set(busy.now + 1);
    get<Me>('me').then(v => { whoami.set(v); fail(undefined); }, fail).finally(() => busy.set(busy.now - 1));
  }, [address, round]);
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    unfold(false);
    main.current!.focus({ preventScroll: true });
    scrollTo(0, 0);
  }, [address]);

  if (!who) return <main id="main" aria-busy={!error || undefined}>{error && <><h1>{tenant}</h1><Failure error={error} /></>}</main>;
  const seen = menu.map(([title, pages]) => [title, pages.filter(x => x.may())] as const).filter(([, pages]) => pages.length), pages = seen.flatMap(x => x[1]);
  const [name = '', ...rest] = place, key = name || (pages[0]?.key ?? 'account'), now = pages.find(x => x.key === key);
  return <>
    <a className="skip" href="#main" onClick={ev => { ev.preventDefault(); main.current!.focus(); }}>Skip to the content</a>
    <header id="top">
      <button id="menu" className="quiet" aria-expanded={open} aria-controls="nav" onClick={() => unfold(!open)}><Icon name="menu" />Menu</button>
      <a className="mark" href="#"><Logo /><span><strong>{tenant}</strong><small>Wardreeve</small></span></a>
      <button className="find" onClick={() => find(true)}><Icon name="search" /><span>Search or go to</span><kbd>Ctrl K</kbd></button>
      <span id="who"><Theme /><a href="#account" aria-current={key === 'account' ? 'page' : undefined}>{who.user.name || who.user.username}</a><Button tone="quiet" onClick={() => { location.href = base + '/oauth/logout'; }}>Sign out</Button></span>
    </header>
    <nav id="nav" aria-label="Sections" className={open ? 'open' : undefined}>{seen.map(([title, pages]) => <div key={title}>{title && <h2>{title}</h2>}<ul>{pages.map(x => <li key={x.key}><a href={'#' + x.key} aria-current={x === now ? 'page' : undefined}><Icon name={x.key} />{x.name}</a></li>)}</ul></div>)}</nav>
    <main id="main" ref={main} tabIndex={-1} aria-busy={waiting > 0 || undefined}><Guard key={address}><View of={key === 'account' ? Account : now?.view ?? Missing} rest={rest} /></Guard></main>
    <Toasts /><Dialogs />{finding && <Finder pages={pages} close={() => find(false)} />}
  </>;
}
const View = ({ of, rest }: { of: (rest: string[]) => ReactNode; rest: string[] }) => <>{of(rest)}</>;

const Logo = () => <svg className="logo" viewBox="0 0 32 32" width="28" height="28" aria-hidden="true"><path d="M7 2h18a3 3 0 0 1 3 3v12.500C28 24 22.500 28 16 30 9.500 28 4 24 4 17.500V5a3 3 0 0 1 3-3z" /><path className="wards" d="M9 9h3.200v6.200h2.200V11h3.200v4.200h2.200V9H23v12.200h-5.400v-3h-3.200v3H9z" /></svg>;

// ------------------------------------------------------------------ light and dark

const themes = { system: 'As the system', light: 'Light', dark: 'Dark' };
/** Kept in the browser, besides the application that sent somebody to their account (account.tsx). */
const kept = () => { try { return localStorage.getItem('theme') ?? 'system'; } catch { return 'system'; } };
const dress = (t: string) => { if (t === 'system') delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = t; };
dress(kept());
function Theme() {
  const [t, set] = useState(kept);
  return <label className="theme"><Icon name="theme" /><span className="sr">Colors</span><select value={t} onChange={ev => { const v = ev.target.value; try { localStorage.setItem('theme', v); } catch { /* not kept, then */ } dress(v); set(v); }}>{Object.entries(themes).map(([k, name]) => <option key={k} value={k}>{name}</option>)}</select></label>;
}

// ------------------------------------------------------------------ search and go

type Hit = { key: string; name: string; note: string; icon: IconName; to: string[] };
function Finder({ pages, close }: { pages: Page[]; close: () => void }) {
  const box = useRef<HTMLDialogElement>(null), [q, ask] = useState(''), [people, meet] = useState<Hit[]>([]), [pick, choose] = useState(0);
  useEffect(() => { box.current!.showModal(); }, []);
  useEffect(() => {
    if (q.trim().length < 2 || !can('tenant:users.read')) { meet([]); return; }
    let wanted = true;
    const timer = setTimeout(() => get<Paged<User>>('users', { search: q.trim(), limit: 6 }).then(r => { if (wanted) meet(r.items.map(u => ({ key: u.id, name: u.username, note: u.name || u.kind, icon: 'users', to: ['users', u.id] }))); }, () => {}), 150);
    return () => { wanted = false; clearTimeout(timer); };
  }, [q]);
  const words = q.toLowerCase().trim(), all: Hit[] = [...pages.map(x => ({ key: x.key, name: x.name, note: 'Page', icon: x.key, to: [x.key] })), { key: 'account', name: 'My account', note: 'Page', icon: 'users' as const, to: ['account'] }];
  const hits = [...all.filter(x => x.name.toLowerCase().includes(words)), ...people], now = Math.min(pick, hits.length - 1);
  const take = (h?: Hit) => { if (h) { box.current!.close(); go(...h.to); } };
  return <dialog ref={box} className="finder" aria-label="Search or go to" onClose={close} onClick={ev => { if (ev.target === box.current) box.current.close(); }}>
    <input type="text" role="combobox" aria-label="A page or a person" aria-expanded="true" aria-controls="hits" aria-activedescendant={hits[now] ? 'hit' + now : undefined} aria-autocomplete="list" placeholder="A page or a person" autoComplete="off" spellCheck={false} value={q} onChange={ev => { ask(ev.target.value); choose(0); }}
      onKeyDown={ev => { const step = { ArrowDown: 1, ArrowUp: -1 }[ev.key]; if (step) { ev.preventDefault(); choose((now + step + hits.length) % (hits.length || 1)); } else if (ev.key === 'Enter') { ev.preventDefault(); take(hits[now]); } }} />
    <ul id="hits" role="listbox" aria-label="Found">{hits.map((h, i) => <li key={h.key} id={'hit' + i} role="option" aria-selected={i === now} onClick={() => take(h)} onMouseMove={() => choose(i)}><Icon name={h.icon} /><span>{h.name}</span><small>{h.note}</small></li>)}</ul>
    {!hits.length && <p className="empty">Nothing is called that.</p>}
  </dialog>;
}

createRoot(document.getElementById('app')!, { onUncaughtError: console.error }).render(<Guard><Shell /></Guard>);
