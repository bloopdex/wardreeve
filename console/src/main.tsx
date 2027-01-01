// The console: who is here, which pages there are, and showing the one the address names.
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import './console.css';
import { Analysis, Assignments, RequestsPage, Reviews } from './access';
import { Applications, newApplication } from './apps';
import { Audit } from './audit';
import { Developers } from './developers';
import { Explorer } from './explorer';
import { Icon, Mark, type IconName } from './icons';
import { word, at, base, called, can, canAll, get, technical, tenant, whoami, type Paged } from './lib';
import { Overview, Status } from './overview';
import { AllSessions, Groups, Services, Users, newGroup, newService, newUser } from './people';
import { may, nav } from './places';
import { Connections } from './providers';
import { Roles } from './roles';
import { Authentication, Keys, Organization, Tenants } from './settings';
import { Frame, useShell } from './shell';
import type { App, Group, RoleRow, User } from './types';
import { Empty, Failure, Go, Head, docs } from './ui';
import { Webhooks } from './webhooks';
import { tr } from './i18n.ts';

const views: Record<string, (rest: string[]) => ReactNode> = {
  overview: rest => <Overview days={rest[0]} />, apps: Applications, users: Users, groups: Groups, services: Services, sessions: () => <AllSessions />, explorer: Explorer, roles: Roles, assignments: Assignments, requests: RequestsPage, reviews: Reviews, analysis: () => <Analysis />,
  authentication: () => <Authentication />, keys: () => <Keys />, connections: Connections, developers: Developers, webhooks: Webhooks, audit: Audit, status: () => <Status />, organization: () => <Organization />, tenants: () => <Tenants />,
};
/** The account page, which is not a part of the console. */
const mine = base + '/account/';
const Missing = () => <><Head title={tr`Page not found`} /><Empty icon="search" title={tr`There is nothing at this address`} action={<Go to={['']}>{tr`Go to the start`}</Go>}>{tr`The page may have been removed, or your role does not include it.`}</Empty></>;

function Shell() {
  const [finding, find] = useState(false), shell = useShell(), who = whoami.use(), dev = technical.use();
  useEffect(() => {
    const key = (ev: KeyboardEvent) => { if ((ev.ctrlKey || ev.metaKey) && ev.key === 'k') { ev.preventDefault(); find(true); } };
    addEventListener('keydown', key);
    return () => removeEventListener('keydown', key);
  }, []);
  if (!who) return <main id="main" aria-busy={!shell.error || undefined}>{shell.error && <><h1>{tenant}</h1><Failure error={shell.error} /></>}</main>;
  const { place } = shell, seen = nav.map(([title, list]) => [title, list.map(x => ({ ...x, keys: x.keys.filter(may) })).filter(x => x.keys.length)] as const).filter(([, list]) => list.length);
  if (!seen.length || place[0] === 'account') { location.replace(mine + '#' + (place[0] === 'account' ? place.slice(1) : place).join('/')); return null; } // nothing to manage here
  const [name = '', ...rest] = place, key = name || seen[0]![1][0]!.keys[0]!, View = may(key) ? views[key]! : Missing;
  return <><Frame shell={shell} home={tr`Sections`} note="Wardreeve" logo={<Mark size={26} />} find={() => find(true)}
    nav={seen.map(([title, list]) => [title, list.map(x => ({ icon: x.icon, name: x.name, to: at(x.keys[0]!), now: x.keys.some(k => k === key) }))])}
    extra={dev && <button type="button" className="pill" data-tip={tr`Identifiers and raw data are shown. Switch this off.`} onClick={() => technical.set(false)}><Icon name="terminal" /><span>{tr`Technical view`}</span><Icon name="no" /></button>}
    items={[{ name: tr`Your account`, icon: 'account', to: mine }, { name: tr`${dev ? tr`Hide` : tr`Show`} technical details`, icon: 'terminal', run: () => technical.set(!dev) }, { name: tr`Documentation`, icon: 'book', run: () => { open(docs, '_blank', 'noreferrer'); } }]}>
    <Page of={View} rest={rest} /></Frame>{finding && <Finder close={() => find(false)} />}</>;
}
const Page = ({ of, rest }: { of: (rest: string[]) => ReactNode; rest: string[] }) => <>{of(rest)}</>;

// ------------------------------------------------------------------ search and go

type Hit = { key: string; name: string; note?: string; icon: IconName; to?: string[]; run?: () => unknown; /** other words that find it */ also?: string };
/** Everything one can go to or begin, for the person who is here. */
function commands(): [string, Hit[]][] {
  const page = (name: string, icon: IconName, to: string[], also = ''): Hit | false => may(to[0]!) && { key: 'page ' + name, name, icon, to, also }, write = canAll('tenant:users.write');
  const pages = [...nav.flatMap(([, l]) => l.flatMap(x => x.keys.slice(0, 1).map(k => page(x.name, x.icon, [k])))),
    page(tr`Role assignments`, 'roles', ['assignments'], tr`who has which role`), page(tr`Access requests`, 'governance', ['requests'], 'approve'), page(tr`Access reviews`, 'governance', ['reviews'], 'recertification'), page(tr`Access insights`, 'governance', ['analysis'], tr`analysis unused`), page(tr`Signing keys`, 'keys', ['keys'], tr`jwks rotate`),
    page(tr`Who has access?`, 'explorer', ['explorer', 'who']), page(tr`Relationship graph`, 'explorer', ['explorer', 'graph']), page(tr`Simulate a change`, 'explorer', ['explorer', 'whatif'], tr`what if`), page(tr`Quickstart`, 'developers', ['developers'], tr`sdk connect`), page(tr`API reference`, 'developers', ['developers', 'api'], tr`openapi endpoints errors`)].filter(x => !!x);
  const actions = [canAll('application:write') && { name: tr`Create an application`, icon: 'apps', run: newApplication }, write && { name: tr`Add a user`, icon: 'users', also: tr`invite person`, run: newUser }, canAll('tenant:groups.write') && { name: tr`Create a group`, icon: 'groups', run: newGroup }, write && { name: tr`Create a service account`, icon: 'services', also: tr`machine token`, run: newService },
    canAll('tenant:roles.write') && { name: tr`Create a role`, icon: 'roles', to: ['roles', 'new'] }, canAll('tenant:connections.write') && { name: tr`Connect an identity provider`, icon: 'connections', also: tr`sso google microsoft saml`, to: ['connections', 'new'] }, canAll('tenant:webhooks.write') && { name: tr`Add a webhook`, icon: 'webhooks', also: 'endpoint', to: ['webhooks', 'new'] },
    may('explorer') && { name: tr`Check someone’s access`, icon: 'explorer', also: tr`explain decision why`, to: ['explorer'] }, { name: technical.now ? tr`Hide technical details` : tr`Show technical details`, icon: 'terminal', also: tr`ids debug developer`, run: () => technical.set(!technical.now) }].filter(x => !!x).map(x => ({ ...x, key: 'do ' + x.name })) as Hit[];
  return [[tr`Actions`, actions], [tr`Pages`, pages]];
}

function Finder({ close }: { close: () => void }) {
  const box = useRef<HTMLDialogElement>(null), list = useRef<HTMLUListElement>(null), [q, ask] = useState(''), [{ of, things }, meet] = useState<{ of: string; things: Hit[] }>({ of: '', things: [] }), [pick, choose] = useState(0), [all] = useState(commands);
  useEffect(() => { box.current!.showModal(); }, []);
  useEffect(() => {
    const search = q.trim(), fits = (s: string) => s.toLowerCase().includes(search.toLowerCase());
    if (search.length < 2) { meet({ of: search, things: [] }); return; }
    let wanted = true;
    const look = <T,>(may: string, path: string, query: Record<string, string | number>, hit: (x: T) => Hit | false) => can(may) ? get<Paged<T>>(path, query).then(r => r.items.map(hit).filter(x => !!x).slice(0, 6), () => []) : [];
    const timer = setTimeout(async () => {
      const found = await Promise.all([look<User>('tenant:users.read', 'users', { search, limit: 6 }, u => ({ key: u.id, name: called(u), note: u.name || (u.kind === 'service' ? tr`Service account` : tr`User`), icon: u.kind === 'service' ? 'services' : 'users', to: ['users', u.id] })),
        look<Group>('tenant:groups.read', 'groups', { search, limit: 6 }, g => ({ key: g.id, name: g.name, note: tr`Group`, icon: 'groups', to: ['groups', g.id] })),
        look<App>('application:read', 'applications', {}, a => fits(a.name + ' ' + a.slug) && { key: a.id, name: a.name, note: tr`Application`, icon: 'apps', to: ['apps', a.slug] }),
        look<RoleRow>('tenant:read', 'roles', {}, r => { const name = r.settings.title || word(r.name); return fits(name + ' ' + r.name) && { key: 'role ' + r.name, name, note: tr`Role`, icon: 'roles', to: ['roles', r.name] }; })]);
      if (wanted) meet({ of: search, things: found.flat() });
    }, 150);
    return () => { wanted = false; clearTimeout(timer); };
  }, [q]);
  // What was found by name comes first. Without a word the pages do, which are what one goes to most.
  const words = q.toLowerCase().trim().split(/\s+/), fit = (x: Hit) => words.every(w => (x.name + ' ' + (x.also ?? '')).toLowerCase().includes(w));
  const groups = ([[tr`Results`, things], ...(q.trim() ? all : [...all].reverse()).map(([t, l]) => [t, l.filter(fit)])] as [string, Hit[]][]).filter(([, l]) => l.length), hits = groups.flatMap(([, l]) => l), now = Math.min(pick, hits.length - 1);
  useEffect(() => { list.current?.querySelector('[aria-selected=true]')?.scrollIntoView({ block: 'nearest' }); }, [now]);
  const take = (h?: Hit) => { if (!h) return; box.current!.close(); if (h.to) location.hash = at(...h.to); else h.run!(); };
  return <dialog ref={box} className="finder" aria-label={tr`Search or go to`} onClose={close} onClick={ev => { if (ev.target === box.current) box.current.close(); }}>
    <input type="text" role="combobox" aria-label={tr`Search or go to`} aria-expanded="true" aria-controls="hits" aria-activedescendant={hits[now] ? 'hit' + now : undefined} aria-autocomplete="list" placeholder={tr`Search for people, applications, roles, pages and actions`} autoComplete="off" spellCheck={false} value={q} onChange={ev => { ask(ev.target.value); choose(0); }}
      onKeyDown={ev => { const step = { ArrowDown: 1, ArrowUp: -1 }[ev.key]; if (step) { ev.preventDefault(); choose((now + step + hits.length) % (hits.length || 1)); } else if (ev.key === 'Enter' && !ev.nativeEvent.isComposing) { ev.preventDefault(); if (of === q.trim() || !things.includes(hits[now]!)) take(hits[now]); } }} />
    <ul ref={list} id="hits" role="listbox" aria-label={tr`Results`}>{groups.flatMap(([title, l]) => [<li key={title} role="presentation">{title}</li>, ...l.map(h => { const i = hits.indexOf(h); return <li key={h.key} id={'hit' + i} role="option" aria-selected={i === now} onClick={() => take(h)} onMouseMove={() => { if (i !== now) choose(i); }}><Icon name={h.icon} /><span>{h.name}</span>{h.note && <small>{h.note}</small>}</li>; })])}</ul>
    {!hits.length && <p className="empty" role="status">{tr`Nothing matches “${q}”.`}</p>}
    <p className="keys" aria-hidden="true"><span>{tr`${<kbd>↑</kbd>} ${<kbd>↓</kbd>} to choose`}</span><span>{tr`${<kbd>{tr`Enter`}</kbd>} to open`}</span><span>{tr`${<kbd>{tr`Esc`}</kbd>} to close`}</span></p>
  </dialog>;
}

createRoot(document.getElementById('app')!, { onUncaughtError: console.error }).render(<Shell />);
