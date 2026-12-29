// Roles, who holds them, requests, reviews, analysis, and the explorer that answers "who can?" and "why?".
import { api, at, attempt, button, can, canAll, code, dialog, empty, facts, fields, get, h, head, link, me, node, p, pages, panel, refresh, scopeText, sure, table, tabs, tag, toast, tone, tuple, when } from './core.js';
import { readScope, requestTable } from './account.js';

const again = ok => ok && refresh();

// ------------------------------------------------------------------ roles

export async function roles() {
  const [rs, perms, sod] = await Promise.all([get('roles'), get('permissions'), can('tenant:access.read') ? get('sod-rules') : { items: [] }]);
  const write = canAll('tenant:roles.write');
  const edit = r => dialog({ title: r ? 'Edit ' + r.name : 'New role', wide: true, form: [
    { name: 'name', label: 'Name', value: r?.name, required: true, help: r ? 'With another name you get a copy.' : 'Lower-case letters, digits, _ and -.' }, { name: 'description', label: 'Description', value: r?.description, max: 500 },
    ...Object.entries(perms).map(([type, acts]) => ({ name: 'on_' + type, label: { tenant: 'In the organization', application: 'In applications', group: 'In groups' }[type] ?? type, type: 'checks', value: r?.permissions.filter(x => x.startsWith(type + ':')).map(x => x.slice(type.length + 1)), options: [{ value: '*', label: 'Everything here' }, ...Object.entries(acts).sort().map(([a, text]) => ({ value: a, label: [code(a), ' ', text] }))] })),
    { name: 'own', label: 'Over your applications’ objects', type: 'lines', value: r?.permissions.filter(x => !Object.keys(perms).includes(x.split(':')[0])), help: 'One per line, as application.type:action, such as docs.document:read or docs.document:*.' },
    { name: 'includes', label: 'Also has everything of these roles', type: 'checks', value: r?.includes, options: rs.items.filter(x => x.name !== r?.name).map(x => x.name) },
    { name: 'requestable', label: 'People can ask for it', type: 'check', value: r?.settings.requestable }, { name: 'approvals', label: 'Approvals needed', type: 'number', value: r?.settings.approvals ?? 1 }, { name: 'max_minutes', label: 'Longest time in minutes', type: 'number', value: r?.settings.max_minutes ?? 480 },
    { name: 'emergency', label: 'Can be taken at once in an emergency, and is looked at afterwards', type: 'check', value: r?.settings.emergency }],
    run: v => api('PUT', p`roles/${v.name}`, { description: v.description, includes: v.includes, permissions: [...Object.keys(perms).flatMap(t => v['on_' + t].map(a => t + ':' + a)), ...v.own],
      settings: v.requestable || v.emergency ? { requestable: v.requestable, approvals: v.requestable ? v.approvals : 0, max_minutes: v.max_minutes, emergency: v.emergency } : {} }) }).then(again);
  return [head('Roles', write && button('New role', () => edit(), 'primary')),
    table([['Role', r => [h('strong', {}, r.name), r.builtin && [' ', tag('built in')], r.settings.requestable && [' ', tag('can be asked for')], r.settings.emergency && [' ', tag('emergency', 'warn')], h('div', { class: 'small' }, r.description)]],
      ['Permissions', r => r.effective.map(x => tag(x))], ['Includes', r => r.includes?.map(x => tag(x))], ['', r => h('div', { class: 'row' }, link('Who has it', 'assignments', 'role', r.name), write && !r.builtin && [button('Edit', () => edit(r)), button('Delete', () => sure('Delete the role ' + r.name + '?', 'This works only if nobody holds it.', 'Delete', () => api('DELETE', p`roles/${r.name}`)).then(again), 'danger')])]], rs.items, '', 'Roles'),
    panel('Separation of duties', h('p', {}, 'A rule says how many of its roles one person may hold at the same time. Assignments and requests that would break it are refused.'),
      table([['Rule', r => r.name], ['Roles', r => r.roles.map(x => tag(x))], ['At most', r => r.max_held], ['', r => write && button('Remove', () => sure('Remove this rule?', r.name, 'Remove', () => api('DELETE', p`sod-rules/${r.id}`)).then(again), 'danger')]], sod.items, 'There are no rules.', 'Rules'),
      write && button('New rule', () => dialog({ title: 'New rule', form: [{ name: 'name', label: 'Name', required: true, max: 200 }, { name: 'roles', label: 'Roles', type: 'checks', options: rs.items.map(r => r.name) }, { name: 'max_held', label: 'One person holds at most', type: 'number', min: 1, value: 1 }], run: v => api('POST', 'sod-rules', v) }).then(again)))];
}

// ------------------------------------------------------------------ assignments

export async function assignments([by, id]) {
  const query = by === 'role' ? { role: id } : by === 'user' || by === 'group' ? { subject_type: by, subject_id: id } : {};
  const rs = (await get('roles')).items;
  const assign = type => dialog({ title: 'Assign a role', submit: 'Assign', form: [
    { name: 'id', label: type === 'user' ? 'Username or email' : 'Name of the group', type, required: true, value: by === type ? id : '' }, { name: 'role', label: 'Role', type: 'select', value: by === 'role' ? id : 'admin', options: rs.map(r => ({ value: r.name, label: r.name + (r.description ? ' – ' + r.description : '') })) },
    { name: 'scope', label: 'Where', value: 'tenant', required: true, help: '“tenant” for everything, or an object such as application:ID, group:ID or docs.folder:7.' }, { name: 'expires_at', label: 'Until (optional)', type: 'when' }],
    run: v => api('POST', 'assignments', { role: v.role, scope: readScope(v.scope), subject: type === 'user' ? { type, id: v.id } : { type, id: v.id, relation: 'member' }, expires_at: v.expires_at }) }).then(again);
  return [head('Role assignments', button('Assign to a person', () => assign('user'), 'primary'), button('Assign to a group', () => assign('group'))),
    by && h('p', {}, 'Only those of ', by === 'role' ? tag(id) : by + ' ' + id, '. ', link('Show all', 'assignments')),
    await pages('assignments', query, [['Who', a => link(a.name || a.subject.id, a.subject.type === 'user' ? 'users' : 'groups', a.subject.id)], ['Role', a => tag(a.role)], ['Where', a => scopeText(a.scope)], ['Until', a => a.expires_at ? when(a.expires_at) : 'always'], ['From', a => a.source || 'by hand'],
      ['', a => button('Take away', () => sure('Take the role away?', (a.name || a.subject.id) + ' loses “' + a.role + '” on ' + scopeText(a.scope) + ' at once.', 'Take away', () => api('POST', 'assignments/remove', { role: a.role, scope: a.scope, subject: a.subject })).then(again), 'danger')]], 'Nobody holds a role here.', 'Assignments')];
}

// ------------------------------------------------------------------ requests and reviews

export async function requests([state = 'pending']) {
  const { items } = await get('requests', state === 'unchecked' ? { unchecked: true } : { state: state === 'all' ? '' : state });
  const decide = (r, approve) => dialog({ title: approve ? 'Approve this request?' : 'Refuse this request?', text: r.requester + ': ' + r.reason, danger: !approve, submit: approve ? 'Approve' : 'Refuse', form: [{ name: 'comment', label: 'Comment', max: 1000 }], run: v => api('POST', p`requests/${r.id}/decide`, { approve, comment: v.comment }) }).then(again);
  return [head('Requests for access'), tabs([['Waiting', 'requests', 'pending'], ['Approved', 'requests', 'approved'], ['Emergencies to look at', 'requests', 'unchecked'], ['All', 'requests', 'all']], state),
    requestTable(items, r => [r.state === 'pending' && r.requester_id !== me.user.id && [button('Approve', () => decide(r, true), 'primary'), button('Refuse', () => decide(r, false), 'danger')],
      r.state === 'approved' && button('End', () => attempt(() => api('POST', p`requests/${r.id}/end`)).then(again), 'danger'),
      r.kind === 'emergency' && !r.reviewed_at && r.requester_id !== me.user.id && button('Looked at', () => dialog({ title: 'Close this emergency', text: 'Say what the access was used for and whether that was right.', form: [{ name: 'comment', label: 'Result', type: 'textarea', required: true }], run: v => api('POST', p`requests/${r.id}/review`, v) }).then(again))], 'There is nothing to do.')];
}

export async function reviews([id]) {
  if (id) return review(id);
  const { items } = await get('reviews'), rs = (await get('roles')).items;
  const start = () => dialog({ title: 'Start a review', text: 'Everybody’s access is listed as it is now. Entries that are withdrawn are removed when the review is closed.', submit: 'Start', form: [
    { name: 'name', label: 'Name', required: true, value: 'Review ' + new Date().toISOString().slice(0, 7) }, { name: 'due_at', label: 'To be done by', type: 'when', required: true, value: new Date(Date.now() + 14 * 864e5) },
    { name: 'role', label: 'Only this role', type: 'select', options: [{ value: '', label: 'every role' }, ...rs.map(r => r.name)] }, { name: 'group', label: 'Only this group’s members', type: 'group' }, { name: 'stale_days', label: 'Only people who have not been here for so many days (0: everybody)', type: 'number', value: 0 },
    { name: 'drop_unseen', label: 'Remove what nobody has decided about when it closes', type: 'check' }],
    run: v => api('POST', 'reviews', { name: v.name, due_at: v.due_at, filter: { role: v.role, group: v.group, stale_days: v.stale_days, drop_unseen: v.drop_unseen } }) }).then(r => { if (r) location.hash = '#reviews/' + r.id; });
  return [head('Access reviews', can('tenant:reviews.write') && button('Start a review', start, 'primary')),
    table([['Name', r => link(r.name, 'reviews', r.id)], ['Open', r => r.open + ' of ' + r.items], ['Due', r => when(r.due_at)], ['State', r => r.closed_at ? tag('closed') : tag('open', new Date(r.due_at) < new Date() ? 'bad' : 'warn')]], items, 'No review has been started.', 'Reviews')];
}

async function review(id) {
  const r = await get(p`reviews/${id}`), open = !r.closed_at && can('tenant:reviews.write');
  const mark = x => x.keep === undefined || x.keep === null ? tag('open', 'warn') : x.keep ? tag('keep', 'good') : tag('withdraw', 'bad');
  return [head(r.name, open && button('Close the review', () => sure('Close the review?', 'What was withdrawn is removed now' + (r.filter.drop_unseen ? ', and so is what is still open.' : '. What is still open stays.'), 'Close it', () => api('POST', p`reviews/${id}/close`)).then(v => { if (v) { toast(v.removed + ' entries were removed.'); refresh(); } }), 'primary')),
    h('p', {}, r.open + ' of ' + r.items + ' entries are open. Due ', when(r.due_at), '.'),
    await pages(p`reviews/${id}/items`, {}, [['Who', x => x.name || node(x.tuple.subject)], ['Has', x => code(x.tuple.relation.replace('role.', ''))], ['On', x => scopeText(x.tuple.object)], ['Last here', x => when(x.last_used)], ['', x => {
      const cell = h('div', { class: 'row' }), draw = () => cell.replaceChildren(...[mark(x), open && button('Keep', () => set(true)), open && button('Withdraw', () => set(false), 'danger')].filter(Boolean));
      const set = keep => attempt(() => api('PUT', p`reviews/${id}/items/${x.n}`, { keep })).then(ok => { if (ok) { x.keep = keep; draw(); } });
      draw();
      return cell;
    }]], 'Nothing matched.', 'Entries')];
}

export async function analysis() {
  const { items } = await get('analysis');
  const remove = f => f.tuple && f.kind !== 'privileged' && canAll('tenant:access.write') && f.tuple.relation.startsWith('role.') && button('Take away', () => sure('Take this role away?', tuple(f.tuple), 'Take away', () => api('POST', 'assignments/remove', { role: f.tuple.relation.slice(5), scope: f.tuple.object, subject: f.tuple.subject })).then(again), 'danger');
  return [head('Analysis'), h('p', {}, 'Access that is unused, redundant or in conflict, and ways in which someone could gain more than they have.'),
    table([['Level', f => tag(f.level, { critical: 'bad', high: 'bad', warning: 'warn' }[f.level])], ['Kind', f => f.kind.replaceAll('_', ' ')], ['Who', f => f.name || f.subject], ['What', f => f.detail], ['', remove]], items, 'Nothing stands out.', 'Findings')];
}

// ------------------------------------------------------------------ explorer

/** The types and actions of all applications' active models. */
async function vocabulary() {
  const out = {};
  for (const a of (await get('applications')).items) {
    if (!a.active_version) continue;
    try {
      const v = await get(p`applications/${a.id}/versions/${a.active_version}`);
      for (const [t, x] of Object.entries(v.model.types ?? {})) out[a.slug + '.' + t] = Object.keys(x.actions ?? {});
    } catch { /* not visible to this person */ }
  }
  return out;
}

const reasons = { step_up_required: 'A stronger sign-in is needed.', reauthentication_required: 'A fresh sign-in is needed.', approval_required: 'Someone has to approve this first.' };

export function decision(d) {
  const x = d.explanation ?? {}, path = r => [h('strong', {}, r.relation), ' on ', r.on, r.via.length > 0 && h('ol', {}, r.via.map(v => h('li', {}, code(v))))];
  return h('div', {}, h('p', {}, tag(d.result, tone(d.result)), ' ', reasons[d.reason] ?? d.reason.replaceAll('_', ' '), d.message && ': ' + d.message), x.detail && h('p', {}, x.detail),
    facts([d.obligations?.length && ['Obligations', d.obligations.map(o => tag([o.kind, ...(o.args ?? [])].join(' ')))], d.required?.length && ['Would be allowed with', d.required.map(o => tag([o.kind, ...(o.args ?? [])].join(' ')))], x.would_grant?.length && ['Relations that would allow it', x.would_grant.map(r => tag(r))], d.policy_version && ['Policy version', d.policy_version]]),
    x.policies?.length > 0 && [h('h2', {}, 'Policies that decided'), x.policies.map(q => h('details', {}, h('summary', {}, q.effect + ' ' + q.id), h('pre', {}, q.text)))],
    [['Relationships', x.relations], ['Roles', x.roles], ['Refusals', x.denials]].map(([t, l]) => l?.length > 0 && [h('h2', {}, t), h('ul', {}, l.map(r => h('li', {}, path(r), r.granting && tag('this allows it', 'good'))))]),
    x.errors && [h('h2', {}, 'Policies that failed'), h('pre', {}, JSON.stringify(x.errors, null, 2))]);
}

export async function explorer([part = 'check', type, id]) {
  const top = [head('Access explorer'), tabs([['Why?', 'explorer', 'check'], ['Who can?', 'explorer', 'who'], ['What can they do?', 'explorer', 'what'], ['Graph', 'explorer', 'graph']], part)];
  if (part === 'graph') return [...top, await graphPage(type, id)];
  const words = await vocabulary(), types = Object.keys(words);
  if (!types.length) return [...top, empty('No application has an active model yet, so there is nothing to ask about.')];
  const f = fields([part !== 'who' && { name: 'principal', label: 'Who', type: 'user', required: true }, { name: 'type', label: 'Type of object', type: 'select', options: types },
    part !== 'what' && { name: 'id', label: 'ID of the object', required: true }, { name: 'action', label: 'Wants to', type: 'select', options: words[types[0]] },
    { name: 'attributes', label: 'Attributes of the object (optional)', type: 'json', rows: 2, placeholder: '{"class": "secret"}' }, { name: 'context', label: 'Context (optional)', type: 'json', rows: 2 }]);
  const out = h('div', { 'aria-live': 'polite' });
  f.input('type').addEventListener('change', () => f.input('action').replaceChildren(...words[f.input('type').value].map(a => h('option', {}, a))));
  const ask = async v => {
    const resource = { type: v.type, id: v.id ?? '', attributes: v.attributes }, context = v.context;
    if (part === 'check') return decision((await api('POST', 'check', { requests: [{ principal: v.principal, action: v.action, resource, context, explain: true }] })).decisions[0]);
    if (part === 'who') {
      const r = await api('POST', 'list-subjects', { action: v.action, resource, context, limit: 500 });
      return [r.everyone && h('p', { class: 'warning' }, 'Everybody can: a relationship names all users.'), r.policies?.length > 0 && h('p', { class: 'small' }, 'These policies can allow it for further people, depending on the case: ', r.policies.map(x => tag(x))), table([['Username', u => link(u.username, 'users', u.id)], ['Name', u => u.name], ['', u => u.conditional && tag('depends on the case', 'warn')]], r.users, 'Nobody.', 'People'), !r.complete && h('p', { class: 'warning' }, 'There are more; the list was cut off.')];
    }
    const r = await api('POST', 'list-objects', { principal: v.principal, action: v.action, resource, context }), under = r.under?.map(node) ?? [];
    return [r.all && h('p', { class: 'warning' }, 'All objects of this type.'), r.all_conditional && h('p', {}, tag('depends on the case', 'warn'), ' possibly all objects of this type.'), under.length > 0 && h('p', {}, 'Everything inside ', under.map(x => tag(x))), r.except?.length > 0 && h('p', {}, 'Except inside ', r.except.map(x => tag(node(x), 'bad'))),
      table([['Object', o => code(o.id)], ['', o => o.maybe && tag('depends on the case', 'warn')]], [...(r.ids ?? []).map(x => ({ id: x })), ...(r.conditional_ids ?? []).map(x => ({ id: x, maybe: true }))], 'No single object.', 'Objects'), !r.complete && h('p', { class: 'warning' }, 'The list was cut off.')];
  };
  return [...top, h('form', { class: 'panel cols', onsubmit: ev => { ev.preventDefault(); attempt(async () => out.replaceChildren(h('div', { class: 'panel' }, await ask(await f.read())))).then(ok => ok ?? out.replaceChildren()); } }, f.el.map(x => h('div', {}, x)), h('div', {}, h('button', { class: 'primary wide' }, 'Ask'))), out];
}

async function graphPage(type = 'user', id = '') {
  const form = h('form', { class: 'row panel', onsubmit: ev => { ev.preventDefault(); location.hash = at('explorer', 'graph', t.value.trim(), i.value.trim()); } });
  const t = h('input', { 'aria-label': 'Type', value: type, required: true, placeholder: 'user, group, tenant or docs.document' }), i = h('input', { 'aria-label': 'ID', value: id, required: true, placeholder: 'ID' });
  form.append(t, i, h('button', { class: 'primary' }, 'Show'));
  if (!id) return [form, empty('Name an object, person or group. You see what it reaches and who reaches it.')];
  const [up, down] = await Promise.all([true, false].map(u => get('graph', { type, id, up: u })));
  const names = { ...up.names, ...down.names }, start = type + ':' + id;
  const part = (title, g, upward) => panel(title, g.edges.length ? [picture(g.edges, start, names, upward), !g.complete && h('p', { class: 'warning' }, 'Only a part is shown.'), h('details', {}, h('summary', {}, 'As a list'), h('ul', {}, g.edges.map(x => h('li', {}, code(tuple(x))))))] : empty('Nothing.'));
  return [form, part('What it reaches', up, true), part('Who reaches it', down, false)];
}

/** Draws relationships from left to right by their distance from the start. */
function picture(edges, start, names, upward) {
  const pos = new Map([[start, [0, 0]]]), rows = [1], key = n => n.type + ':' + n.id, name = k => names[k] ?? names[k.slice(k.indexOf(':') + 1)] ?? k.slice(k.indexOf(':') + 1);
  const shown = edges.slice(0, 120);
  for (const x of shown) {
    const to = key(upward ? x.object : x.subject), col = x.depth + 1;
    if (pos.has(to)) continue;
    pos.set(to, [col, rows[col] ?? 0]);
    rows[col] = (rows[col] ?? 0) + 1;
  }
  const W = 250, H = 58, w = 170, cut = s => s.length > 24 ? s.slice(0, 23) + '…' : s;
  const height = Math.max(...rows.map(x => x ?? 0)) * H + 10, width = rows.length * W - (W - w) + 10;
  const xy = k => { const [c, r] = pos.get(k); return [c * W + 5, r * H + 5]; };
  return h('div', { class: 'scroll' }, h('svg', { class: 'graph', viewBox: `0 0 ${width} ${height}`, role: 'img', 'aria-label': 'Relationships; the same as a list below', width, height },
    h('defs', {}, h('marker', { id: 'arrow', viewBox: '0 0 8 8', refX: 8, refY: 4, markerWidth: 7, markerHeight: 7, orient: 'auto' }, h('path', { d: 'M0 0 8 4 0 8z', class: 'tip' }))),
    shown.map(x => {
      const a = key(upward ? x.subject : x.object), b = key(upward ? x.object : x.subject);
      if (!pos.has(a) || !pos.has(b)) return null;
      const [ax, ay] = xy(a), [bx, by] = xy(b), x1 = ax + w, y1 = ay + 21, y2 = by + 21;
      return h('g', {}, h('path', { d: bx > ax ? `M${x1} ${y1}C${x1 + 40} ${y1} ${bx - 40} ${y2} ${bx} ${y2}` : `M${ax + w / 2} ${ay + 42}C${ax + w / 2} ${ay + 60} ${bx + w / 2} ${by + 60} ${bx + w / 2} ${by + 42}`, 'marker-end': 'url(#arrow)' }), h('text', { x: bx > ax ? bx - 6 : bx + w / 2, y: y2 - 6, 'text-anchor': 'end' }, x.relation));
    }),
    [...pos.keys()].map(k => { const [x, y] = xy(k); return h('g', {}, h('rect', { x, y, width: w, height: 42, rx: 6, class: k === start ? 'start' : null }), h('text', { x: x + 8, y: y + 17 }, cut(name(k))), h('text', { x: x + 8, y: y + 33, class: 'sub' }, cut(k.slice(0, k.indexOf(':')))), h('title', { svg: true }, k)); })));
}
