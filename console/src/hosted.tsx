// The account page that Wardreeve offers to applications without one of their own. It is for everybody, carries the
// organization's name and logo, and is not a part of the console.
import { createRoot } from 'react-dom/client';
import './console.css';
import { views } from './account';
import { base, can, get, p, tenant, useData, whoami } from './lib';
import { Frame, useShell } from './shell';
import type { Home } from './types';
import { Empty, Failure, Go, Head } from './ui';
import { tr } from './i18n.ts';

// An application can send people here (?from=its client ID); the tab remembers it, also over a new sign-in.
const from = (() => { try { const id = new URLSearchParams(location.search).get('from'); if (id) sessionStorage.setItem('from', id); return sessionStorage.getItem('from'); } catch { return null; } })();
function Back() {
  const q = useData(async () => from ? await get<Home>(p`me/clients/${from}`).catch(() => null) : null);
  return q.data?.client_uri ? <a className="button" href={q.data.client_uri}>{tr`Back to ${q.data.name}`}</a> : null;
}

function Hosted() {
  const shell = useShell(), who = whoami.use(), { place } = shell;
  if (!who) return <main id="main" aria-busy={!shell.error || undefined}>{shell.error && <><h1>{tenant}</h1><Failure error={shell.error} /></>}</main>;
  const [part = '', ...rest] = place[0] === 'account' ? place.slice(1) : place, view = views[part || 'account'], logo = document.body.dataset.logo;
  return <Frame shell={shell} home={tr`Sections`} note={tr`Your account`} logo={logo ? <img src={logo} alt="" height="28" /> : <i className="swatch" />}
    nav={[['', Object.entries(views).map(([k, v]) => ({ icon: v.icon, name: v.name, to: k === 'account' ? '#' : '#' + k, now: v === view }))]]}
    items={[can('tenant:read') && { name: tr`Open the console`, icon: 'overview', to: base + '/console/' }]}>
    <Head title={view?.name ?? tr`Page not found`} lead={view?.lead}><Back /></Head>
    {view ? view.show(rest) : <Empty icon="search" title={tr`There is nothing at this address`} action={<Go to={['']}>{tr`Go to your profile`}</Go>} />}</Frame>;
}

createRoot(document.getElementById('app')!, { onUncaughtError: console.error }).render(<Hosted />);
