// The console: who is here, which pages there are, and showing the one the address names.
import { Problem, base, button, can, get, h, me, setMe } from './core.js';
import account from './account.js';
import { groups, services, users } from './directory.js';
import { analysis, assignments, explorer, requests, reviews, roles } from './access.js';
import applications from './apps.js';
import { audit, connections, keys, organization, tenants, webhooks } from './settings.js';

const system = 'system';
const menu = [
  ['', [['account', 'My account', account, () => true]]],
  ['People', [['users', 'Users', users, () => can('tenant:users.read')], ['groups', 'Groups', groups, () => can('tenant:groups.read')], ['services', 'Service accounts', services, () => can('tenant:users.read')]]],
  ['Access', [['apps', 'Applications', applications, () => can('application:read')], ['explorer', 'Explorer', explorer, () => can('application:decisions.explain')], ['roles', 'Roles', roles, () => can('tenant:read')], ['assignments', 'Assignments', assignments, () => can('tenant:access.read')],
    ['requests', 'Requests', requests, () => can('tenant:requests.approve') || can('application:requests.approve') || can('group:requests.approve') || can('tenant:access.read')], ['reviews', 'Reviews', reviews, () => can('tenant:access.read') || can('tenant:reviews.write')], ['analysis', 'Analysis', analysis, () => can('tenant:access.read')]]],
  ['Settings', [['organization', 'Organization', organization, () => can('tenant:read')], ['connections', 'Identity providers', connections, () => can('tenant:connections.read')], ['webhooks', 'Webhooks', webhooks, () => can('tenant:webhooks.write')], ['keys', 'Signing keys', keys, () => can('tenant:keys.read')], ['audit', 'Audit log', audit, () => can('tenant:audit.read')]]],
  ['Platform', [['tenants', 'Tenants', tenants, () => me.tenant.slug === system && can('tenant:read')]]],
];

const nav = document.getElementById('nav'), main = document.getElementById('main'), burger = document.getElementById('menu');

function route() {
  let s = location.hash.slice(1);
  if (/^[^/]*%2F/i.test(s)) s = decodeURIComponent(s); // the sign-in pages escape the whole address
  return s.split('/').map(decodeURIComponent);
}

let turn = 0;
async function show(first) {
  const mine = ++turn;
  let [name, ...rest] = ['account'];
  try { [name, ...rest] = route(); } catch { /* not an address of ours */ }
  try {
    setMe(await get('me')); // rights and sign-in methods can have changed
    if (mine !== turn) return;
    const seen = menu.map(([title, items]) => [title, items.filter(x => x[3]())]).filter(([, items]) => items.length);
    const page = seen.flatMap(x => x[1]).find(x => x[0] === (name || 'account'));
    nav.replaceChildren(...seen.flatMap(([title, items]) => [title && h('h2', {}, title), h('ul', {}, items.map(([k, text]) => h('li', {}, h('a', { href: '#' + k, 'aria-current': page?.[0] === k ? 'page' : null }, text))))].filter(Boolean)));
    document.getElementById('who').replaceChildren(h('a', { href: '#account' }, me.user.name || me.user.username), button('Sign out', () => { location.href = base + '/oauth/logout'; }));
    document.title = (page?.[1] ?? 'Not found') + ' – ' + document.body.dataset.tenant;
    main.setAttribute('aria-busy', 'true');
    const content = page ? await page[2](rest.filter((x, i) => x || i < rest.length - 1)) : [h('h1', {}, 'Not found'), h('p', {}, 'There is no such page, or you may not see it.')];
    if (mine === turn) main.replaceChildren(...[content].flat(9).filter(Boolean));
  } catch (x) {
    if (mine !== turn || x.status === 401) return; // on the way to the sign-in pages
    if (!(x instanceof Problem)) console.error(x);
    main.replaceChildren(h('h1', {}, 'This did not work'), h('p', { class: 'error', role: 'alert' }, x.message), x.code === 'step_up_required' ? button('Sign in again', () => { location.href = base + '/login?level=2&to=' + encodeURIComponent(location.hash.slice(1)); }, 'primary') : button('Try again', () => show(), 'primary'));
  } finally {
    if (mine === turn) {
      main.removeAttribute('aria-busy');
      nav.classList.remove('open');
      burger.setAttribute('aria-expanded', 'false');
      if (!first) { main.focus({ preventScroll: true }); scrollTo(0, 0); }
    }
  }
}

burger.addEventListener('click', () => burger.setAttribute('aria-expanded', String(nav.classList.toggle('open'))));
addEventListener('hashchange', () => show());
show(true);
