// The account page that Wardreeve offers to applications without one of their own. It is for everybody, carries the
// organization's name and logo, and is not a part of the console.
import { useState } from 'react';
import { createRoot } from 'react-dom/client';
import './console.css';
import { views } from './account';
import { base, busy, can, get, p, tenant, useData, whoami } from './lib';
import { Skip, Theme, useShell } from './shell';
import type { Home } from './types';
import { Button, Dialogs, Empty, Failure, Guard, Head, Toasts } from './ui';
import { Icon } from './icons';

// An application can send people here (?from=its client ID); the tab remembers it, also over a new sign-in.
const from = (() => { try { const id = new URLSearchParams(location.search).get('from'); if (id) sessionStorage.setItem('from', id); return sessionStorage.getItem('from'); } catch { return null; } })();
function Back() {
  const q = useData(async () => from ? await get<Home>(p`me/clients/${from}`).catch(() => null) : null);
  return q.data?.client_uri ? <a className="button" href={q.data.client_uri}>Back to {q.data.name}</a> : null;
}

function Hosted() {
  const [open, unfold] = useState(false), { place, address, error, main } = useShell(() => unfold(false)), who = whoami.use(), waiting = busy.use();
  if (!who) return <main id="main" aria-busy={!error || undefined}>{error && <><h1>{tenant}</h1><Failure error={error} /></>}</main>;
  const [part = '', ...rest] = place[0] === 'account' ? place.slice(1) : place, view = views[part || 'account'], logo = document.body.dataset.logo;
  return <>
    <Skip to={main} />
    <header id="top">
      <button id="menu" className="quiet" aria-expanded={open} aria-controls="nav" onClick={() => unfold(!open)}><Icon name="menu" />Menu</button>
      <a className="mark" href="#">{logo && <img src={logo} alt="" height="28" />}<span><strong>{tenant}</strong><small>Your account</small></span></a>
      <span id="who"><Theme />{can('tenant:read') && <a href={base + '/console/'}>Console</a>}<Button tone="quiet" onClick={() => { location.href = base + '/oauth/logout'; }}>Sign out</Button></span>
    </header>
    <nav id="nav" aria-label="Sections" className={open ? 'open' : undefined}><ul>{Object.entries(views).map(([k, v]) => <li key={k}><a href={k === 'account' ? '#' : '#' + k} aria-current={v === view ? 'page' : undefined}><Icon name={v[1]} />{v[0]}</a></li>)}</ul></nav>
    <main id="main" ref={main} tabIndex={-1} aria-busy={waiting > 0 || undefined}><Guard key={address}>
      <Head title={view?.[0] ?? 'Not found'} lead={'You are signed in as ' + (who.user.name || who.user.username) + '.'}><Back /></Head>
      {view ? view[2](rest) : <Empty>There is no such page.</Empty>}</Guard></main>
    <Toasts /><Dialogs />
  </>;
}

createRoot(document.getElementById('app')!, { onUncaughtError: console.error }).render(<Guard><Hosted /></Guard>);
