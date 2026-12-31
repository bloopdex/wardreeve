// Roles: what they permit in words, who holds them, and making one step by step.
import { useState, type ReactNode } from 'react';
import { at, api, base, can, canAll, get, go, grants, isID, kindWord, p, plain, refresh, slug, technical, useData, wrong, type Paged } from './lib';
import type { AssignmentRow, Permission, RoleRow, SoDRule } from './types';
import { Source } from './account';
import { Events } from './events';
import { together } from './places';
import { ID, Named, RoleName, Scope } from './names';
import { Value, roles as roleSource, type Common } from './select';
import { Button, Copyable, Empty, Facts, Go, Head, Lead, Link, Load, Menu, More, Pages, Panel, Table, Tag, Technical, Wait, When, Wizard, askThen, many, sure, sureThen, toast, type Field } from './ui';

export const titleOf = (r: RoleRow) => r.settings.title || plain(r.name);
/** Areas in the order of the wizard: where permissions belong, and in what words. */
const areaOf = (type: string) => type.includes('.') ? type.split('.')[0]! : type;
const placeWord = (t: string) => t === 'tenant' ? 'the whole organization' : 'one ' + kindWord(t);

/** Permissions with a star, in words. */
function star(id: string, catalog: Permission[]): string {
  const [t = '', a = ''] = id.split(':'), app = catalog.find(x => x.application && x.application === t.split('.')[0])?.category ?? plain(t.split('.')[0]!);
  const what = t === '*' ? '' : t === 'tenant' ? ' about the organization itself' : t === 'application' ? ' about applications' : t === 'group' ? ' about groups' : t.endsWith('.*') ? ' in ' + app : ' with every ' + kindWord(t) + ' in ' + app;
  return (a === '*' ? 'Everything' : '“' + plain(a) + '”') + what;
}
const starNote = 'Also whatever is added there later.';

/** Several kinds of things can have a permission of the same name: then the kind says which. */
const NameOf = ({ of: x }: { of: Permission }) => <>{x.name}{x.application && <> <span className="kind">{kindWord(x.id.split(':')[0]!)}</span></>}{x.sensitive && <> <Tag tone="warn">Sensitive</Tag></>}</>;
const Told = ({ of: x }: { of: Permission }) => <><p>About {x.resource.toLowerCase()}. It applies where the role is assigned: {x.scopes.map(placeWord).join(', or ')}.{x.constraint && ' ' + x.constraint}{x.relations && x.relations.length > 0 && ' Without a role, people can do this who are ' + x.relations.map(r => plain(r).toLowerCase()).join(' or ') + '.'}</p><ID of={x.id} /></>;
const About = ({ of }: { of: Permission }) => <More label="Details"><Told of={of} /></More>;
const group = <T,>(l: T[], by: (x: T) => string) => { const m = new Map<string, T[]>(); for (const x of l) { const k = by(x); m.set(k, [...m.get(k) ?? [], x]); } return [...m]; };

/** What a list of permissions allows, by category and in words. */
export function Permits({ of, catalog }: { of: string[]; catalog: Permission[] }) {
  const stars = of.filter(x => x.includes('*')), known = catalog.filter(x => of.includes(x.id)), rest = of.filter(x => !x.includes('*') && !catalog.some(c => c.id === x));
  if (!of.length) return <Empty>This role allows nothing yet.</Empty>;
  return <>{stars.length > 0 && <ul className="permits">{stars.map(x => <li key={x}><strong>{star(x, catalog)}</strong> <Tag tone="warn">Sensitive</Tag><p className="small">{starNote}</p><ID of={x} /></li>)}</ul>}
    {group(known, x => x.category).map(([c, l]) => <div key={c}><h3>{c}</h3><ul className="permits">{l.map(x => <li key={x.id}><details><summary><strong><NameOf of={x} /></strong><span className="small">{x.description}</span></summary><Told of={x} /></details></li>)}</ul></div>)}
    {rest.length > 0 && <div><h3>Currently unused</h3><p className="small">No application with published policies knows these. They apply again when one does.</p><ul className="permits">{rest.map(x => <li key={x}>{plain(x.split(':')[1] ?? x)} – {kindWord(x.split(':')[0]!)}<ID of={x} /></li>)}</ul></div>}</>;
}

/** Permissions to choose from, by category, with a search over what they mean. */
function Picker({ name, value, catalog, areas }: { name: string; value: string[]; catalog: Permission[]; areas: string[] }) {
  const [have, set] = useState(value), [q, search] = useState(''), wanted = q.trim().toLowerCase();
  const list = catalog.filter(x => areas.includes(areaOf(x.id.split(':')[0]!))), others = have.filter(x => !x.includes('*') && !catalog.some(c => c.id === x));
  const flip = (id: string) => set(have.includes(id) ? have.filter(x => x !== id) : [...have, id]);
  const by = (id: string) => have.find(x => x.includes('*') && x !== id && grants(x, id));
  const hits = (x: Permission) => !wanted || (x.name + ' ' + x.description + ' ' + x.category + ' ' + x.resource + ' ' + x.id).toLowerCase().includes(wanted);
  const types = [...new Set(list.map(x => x.id.split(':')[0]!))], wide = [...new Set([...types.map(t => t + ':*'), ...areas.filter(a => types.some(t => t.startsWith(a + '.')) && types.length > 1).map(a => a + '.*:*'), ...have.filter(x => x.includes('*') && (areas.includes(areaOf(x.split(':')[0]!)) || x.startsWith('*')))])];
  const box = (id: string, label: ReactNode, note: ReactNode, more?: ReactNode) => { const from = by(id); return <li key={id}><label className="check"><input type="checkbox" checked={have.includes(id) || !!from} disabled={!!from} onChange={() => flip(id)} /><span>{label}</span></label><p className="small">{note}{from && ' Contained in “' + star(from, catalog) + '”.'}</p>{more}</li>; };
  const shown = group(list.filter(hits), x => x.category), stars = wide.filter(x => !wanted || star(x, catalog).toLowerCase().includes(wanted)), count = have.length;
  return <><Value name={name} value={have} />
    <div className="toolbar"><input type="search" className="grow" aria-label="Search permissions" placeholder="Search permissions" value={q} onChange={ev => search(ev.target.value)} onKeyDown={ev => { if (ev.key === 'Enter') ev.preventDefault(); }} /><span role="status">{count} selected</span>{count > 0 && <Button tone="quiet" onClick={() => set([])}>Clear</Button>}</div>
    {shown.map(([c, l]) => { const n = l.filter(x => have.includes(x.id) || by(x.id)).length; return <details key={c + !!wanted} className="choices" open={!!wanted || n > 0 || shown.length < 3}><summary>{c}<span className="small">{n} of {l.length}</span></summary>
      <ul>{l.map(x => box(x.id, <NameOf of={x} />, x.description, <About of={x} />))}</ul></details>; })}
    {stars.length > 0 && <details className="choices" open={stars.some(x => have.includes(x))}><summary>Whole areas<span className="small">{stars.filter(x => have.includes(x)).length} of {stars.length}</span></summary><ul>{stars.map(x => box(x, <>{star(x, catalog)} <Tag tone="warn">Sensitive</Tag></>, starNote))}</ul></details>}
    {others.length > 0 && <details className="choices" open><summary>Currently unused<span className="small">{others.length}</span></summary><ul>{others.map(x => box(x, plain(x.split(':')[1] ?? x), 'About ' + kindWord(x.split(':')[0]!) + '. No application with published policies knows it.'))}</ul></details>}
    {!shown.length && !stars.length && <Empty>No permission matches “{q}”.</Empty>}</>;
}

const catalogOf = async () => (await get<Paged<Permission>>('permissions/catalog')).items;

export function Roles([name, part]: string[]) {
  if (name === 'new') return <Making from={part} />;
  if (name && part === 'edit') return <Making name={name} />;
  return name ? <OneRole name={name} /> : <List />;
}

const loadRoles = () => Promise.all([get<Paged<RoleRow>>('roles'), catalogOf(), can('tenant:access.read') ? get<Paged<SoDRule>>('sod-rules') : { items: [] as SoDRule[] }]);
/** Why a role cannot be deleted now. */
const kept = (r: RoleRow, roles: RoleRow[]) => (r.assignments ?? 0) > 0 ? 'Remove its assignments first' : roles.some(x => x.includes.includes(r.name)) && 'Another role includes it';
const drop = async (r: RoleRow) => { if (await sure('Delete “' + titleOf(r) + '”?', 'Nobody holds it, so nobody loses anything.', 'Delete role', () => api('DELETE', p`roles/${r.name}`), 'The role was deleted.')) { go('roles'); refresh(); } };

function List() {
  const q = useData(loadRoles), write = canAll('tenant:roles.write'), add = write && <Go tone="primary" icon="plus" to={['roles', 'new']}>New role</Go>;
  const top = <Head title="Roles" lead="A role is a named set of permissions. Assign it to people or groups, for the whole organization or for one thing in it." tabs={together('roles')}>{add}</Head>;
  if (!q.data) return <>{top}<Wait on={q} /></>;
  const [{ items: roles }, catalog, { items: rules }] = q.data;
  const rule = () => askThen({
    title: 'Add a separation rule', submit: 'Add rule', run: v => api('POST', 'sod-rules', v), done: 'The rule applies from now on.', text: 'For example: whoever enters payments may not approve them.',
    form: [{ name: 'name', label: 'Name', required: true, max: 200 }, { name: 'roles', label: 'Conflicting roles', type: 'pick', from: roleSource(), many: true, required: true }, { name: 'max_held', label: 'One person may hold at most', unit: 'of them', type: 'number', min: 1, value: 1 }],
  });
  const summary = (r: RoleRow) => { if (r.effective.includes('*:*')) return <Tag tone="warn">Everything</Tag>; const l = catalog.filter(x => r.effective.some(h => grants(h, x.id))), areas = group(l, x => x.category).map(x => x[0]); return <Lead note={areas.slice(0, 3).join(', ') + (areas.length > 3 ? ' and ' + (areas.length - 3) + ' more' : '')}><span className="plain-name">{many(l.length, 'permission')}</span></Lead>; };
  return <>{top}
    <Table name="Roles" rows={roles} text={r => titleOf(r) + ' ' + r.name + ' ' + r.description} called={titleOf} menu={r => [{ name: 'Open', icon: 'arrow', to: at('roles', r.name) }, can('tenant:access.write') && { name: 'Assign', icon: 'users', to: at('assignments', 'role', r.name) }, write && !r.builtin && { name: 'Edit', icon: 'edit', to: at('roles', r.name, 'edit') }, write && r.name !== 'owner' && { name: 'Duplicate', icon: 'copy', to: at('roles', 'new', r.name) },
      write && !r.builtin && { name: 'Delete', icon: 'trash', danger: true, off: kept(r, roles), run: () => drop(r) }]} cols={[
        ['Role', r => <Lead note={r.description}><Link to={['roles', r.name]}>{titleOf(r)}</Link>{r.settings.requestable && <> <Tag>On request</Tag></>}{r.settings.emergency && <> <Tag>Emergency</Tag></>}</Lead>, titleOf], ['Type', r => r.builtin ? 'Built-in' : 'Custom', r => +!r.builtin],
        ['Allows', summary, r => r.effective.length], ['Assigned', r => r.assignments === undefined ? '–' : r.assignments ? <Link to={['assignments', 'role', r.name]}>{many(r.assignments, 'time')}</Link> : <span className="none">Never</span>, r => r.assignments ?? 0]]} />
    <Panel title="Separation of duties" note="Roles that one person must not hold together. Assignments and requests that would break a rule are refused." actions={write && <Button icon="plus" onClick={rule}>Add rule</Button>}>
      <Table name="Rules" rows={rules} called={r => r.name} none={<Empty>No rules yet. Add one when, for example, the person who enters payments must not approve them.</Empty>} menu={r => [write && { name: 'Remove', icon: 'trash', danger: true, run: () => sureThen('Remove this rule?', 'People can then hold the roles of “' + r.name + '” together.', 'Remove', () => api('DELETE', p`sod-rules/${r.id}`), 'The rule was removed.') }]} cols={[['Rule', r => <span className="name">{r.name}</span>], ['Conflicting roles', r => <>{r.roles.map((x, i) => <span key={x}>{i > 0 && ', '}<RoleName of={x} link /></span>)}</>], ['Limit per person', r => r.max_held]]} />
    </Panel>
  </>;
}

const time = (min: number) => min >= 60 ? many(Math.round(min / 6) / 10, 'hour') : many(min, 'minute');
function OneRole({ name }: { name: string }) {
  const q = useData(loadRoles, name), dev = technical.use();
  if (!q.data) return <><Head title={plain(name)} up={['Roles', 'roles']} /><Wait on={q} /></>;
  const [{ items: roles }, catalog, { items: rules }] = q.data, r = roles.find(x => x.name === name), write = canAll('tenant:roles.write');
  if (!r) return <><Head title={plain(name)} up={['Roles', 'roles']} /><Empty icon="roles" title="This role does not exist" action={<Go to={['roles']}>All roles</Go>} /></>;
  const s = r.settings, title = titleOf(r), parts = roles.filter(x => x.includes.includes(name)), mine = rules.filter(x => x.roles.includes(name)), allowed = catalog.filter(x => r.effective.some(h => grants(h, x.id)));
  const spots = [...new Set(allowed.flatMap(x => x.scopes))], names = (l: string[]) => l.map((x, i) => <span key={x}>{i > 0 && ', '}<RoleName of={x} link /></span>);
  return <>
    <Head title={title} state={<Tag>{r.builtin ? 'Built-in' : 'Custom'}</Tag>} up={['Roles', 'roles']} lead={r.description}>
      {write && !r.builtin && <Go to={['roles', name, 'edit']}>Edit</Go>}{can('tenant:access.write') && <Go tone="primary" to={['assignments', 'role', name]}>Assign</Go>}
      <Menu label="More actions for the role" items={[write && name !== 'owner' && { name: 'Duplicate', icon: 'copy', to: at('roles', 'new', name) }, write && !r.builtin && { name: 'Delete', icon: 'trash', danger: true, off: kept(r, roles), run: () => drop(r) }]} /></Head>
    <div className="aside"><div>
      <Panel title="Permissions" note={r.builtin ? 'Built-in roles cannot be changed. Duplicate this one to adapt it.' : undefined}>{r.includes.length > 0 && <p>Includes everything of {names(r.includes)}.</p>}<Permits of={r.effective} catalog={catalog} /></Panel>
      {can('tenant:access.read') && <Panel title="Who has it" actions={<Go tone="quiet" to={['assignments', 'role', name]}>Manage</Go>}><Holders name={name} /></Panel>}
      {can('tenant:audit.read') && <Panel title="History"><Events path="audit" query={{ target: 'role:' + name, limit: 10 }} none="The role itself was not changed since the log began." /></Panel>}
    </div><div>
      <Panel title="About"><Facts list={[['Assigned', r.assignments ? many(r.assignments, 'time') : 'Never'], ['Can apply to', r.effective.includes('*:*') ? 'Everything' : plain(spots.map(placeWord).join(', ')) || 'Nothing at present'], parts.length > 0 && ['Included in', names(parts.map(x => x.name))], mine.length > 0 && ['Conflicts with', names([...new Set(mine.flatMap(x => x.roles))].filter(x => x !== name))],
        ['On request', s.requestable ? s.approvals ? 'Yes, with ' + many(s.approvals, 'approval') : <Tag tone="warn">Yes, without approval</Tag> : 'No'], s.emergency && ['In an emergency', 'At once, with a review afterwards'], (s.requestable || s.emergency) && ['For at most', time(s.max_minutes ?? 0)], (dev || !r.builtin) && ['Name in code', <Copyable line label="Name in code" text={r.name} />]]} />
        {s.requestable && <More label="Link to request it"><Copyable label="Link" text={location.origin + new URL(base, location.href).pathname + '/account/#access/ask/' + name} /></More>}<Technical of={{ Permissions: r.permissions, Effective: r.effective, Settings: r.settings }} /></Panel>
    </div></div>
  </>;
}
const Holders = ({ name }: { name: string }) => <Pages<AssignmentRow> path="assignments" query={{ role: name, limit: 50 }} name="Who has it" none="Nobody has this role." cols={[['Person or group', a => <span className="name"><Named of={a.subject} /></span>], ['Applies to', a => <Scope of={a.scope} />], ['Expires', a => <When at={a.expires_at} />], ['Source', a => <Source of={a.source} />]]} />;

// ------------------------------------------------------------------ making and changing one

function Making({ name, from }: { name?: string; from?: string }) {
  return <Load of={() => Promise.all([get<Paged<RoleRow>>('roles').then(x => x.items), catalogOf(), name ? get<RoleRow>(p`roles/${name}`).catch(() => undefined) : undefined])} on={[name, from]}>{([roles, catalog, now]) => {
    const r = now ?? roles.find(x => x.name === from);
    if (name && (!r || r.builtin)) return <><Head title="Role" up={['Roles', 'roles']} /><Empty icon="roles" title={r ? 'Built-in roles cannot be changed' : 'This role does not exist'} action={<Go to={['roles']}>All roles</Go>} /></>;
    return <Form key={name ?? 'new' + from} old={name ? r : undefined} like={name ? undefined : r} roles={roles} catalog={catalog} />;
  }}</Load>;
}

function Form({ old, like, roles, catalog }: { old?: RoleRow; like?: RoleRow; roles: RoleRow[]; catalog: Permission[] }) {
  const base = old ?? like, apps = [...new Map(catalog.filter(x => x.application).map(x => [x.application, x.category]))];
  const areas: [string, string, string][] = [['tenant', 'The organization', 'People, roles, settings, security and records.'], ['application', 'Applications in Wardreeve', 'Their clients, policies and relationships.'], ['group', 'Groups', 'Their members and what they get.'], ...apps.map(([k, n]) => [k, 'Inside ' + n, 'What people do with its objects.'] as [string, string, string])];
  const inAreas = (l: string[]) => [...new Set(l.flatMap(x => x.startsWith('*') ? areas.map(a => a[0]) : [areaOf(x.split(':')[0]!)]))];
  const start = { title: old ? titleOf(old) : like ? 'Copy of ' + titleOf(like) : '', name: old?.name ?? '', description: base?.description ?? '', like: like?.name ?? '', areas: base ? inAreas(base.permissions) : [], permissions: base?.permissions ?? [], includes: base?.includes ?? [],
    how: base?.settings.emergency ? base.settings.requestable ? ['requestable', 'emergency'] : ['emergency'] : base?.settings.requestable ? ['requestable'] : [], approvals: base?.settings.approvals ?? 1, max_minutes: base?.settings.max_minutes ?? 480 };
  const effective = (d: Record<string, any>) => [...new Set([...d.permissions as string[], ...roles.filter(r => d.includes.includes(r.name)).flatMap(r => r.effective)])];
  return <>
    <Head title={old ? 'Edit “' + titleOf(old) + '”' : 'Create a role'} up={old ? [['Roles', 'roles'], [titleOf(old), 'roles', old.name]] : ['Roles', 'roles']} />
    <Wizard start={start} begun={!!old} submit={old ? 'Save changes' : 'Create role'} text="Your work on this role is not saved." run={async d => {
      const requestable = d.how.includes('requestable'), emergency = d.how.includes('emergency');
      await api('PUT', p`roles/${d.name}`, { description: d.description, permissions: d.permissions, includes: d.includes,
        settings: { ...(d.title !== plain(d.name) && { title: d.title }), ...((requestable || emergency) && { requestable, approvals: requestable ? d.approvals : 0, max_minutes: d.max_minutes, emergency }) } }, undefined, old);
      toast(old ? 'The role was changed, for everybody who holds it.' : 'The role was created. Now assign it to somebody.');
      go('roles', d.name);
      refresh();
    }} steps={d => {
      const eff = effective(d), was = old ? effective({ permissions: old.permissions, includes: old.includes }) : [], added = eff.filter(x => !was.some(h => grants(h, x))), gone = was.filter(x => !eff.some(h => grants(h, x)));
      const risky = eff.filter(x => x.includes('*') || catalog.some(c => c.id === x && c.sensitive));
      return [
        { title: 'Name', note: 'Name it after what people do, such as “Support team”.', form: [
          { name: 'title', label: 'Name', required: true, max: 100, value: d.title }, { name: 'description', label: 'Description', type: 'textarea', rows: 2, max: 500, value: d.description, help: 'People see this when they choose or ask for a role.' },
          !old && !like && { name: 'like', label: 'Start from', type: 'select', value: d.like, options: [{ value: '', label: 'An empty role' }, ...roles.filter(r => r.name !== 'owner').map(r => ({ value: r.name, label: titleOf(r) + (r.description ? ' – ' + r.description : '') }))], help: 'Copies the permissions of another role. You can change them in the next steps.' },
          !old && { name: 'short', label: 'Name in code (optional)', value: d.name, help: 'Policies and tokens use it. Made from the name if you leave it empty, and it cannot be changed later.' }],
          check: v => {
            if (!old) {
              v.name = v.short || slug(v.title);
              if (!v.name || isID(v.name)) throw wrong('Enter a name with letters.');
              if (roles.some(r => r.name === v.name)) throw wrong('A role called “' + v.name + '” in code exists already. Choose another name.');
              const l = roles.find(r => r.name === v.like);
              if (l && v.like !== d.like) Object.assign(v, { permissions: l.permissions, includes: l.includes, areas: inAreas(l.permissions) });
            }
          } },
        { title: 'Scope', note: 'Choose what the role is about. The next step shows only the permissions that belong to it.', form: [
          { name: 'areas', label: 'Areas', type: 'checks', value: d.areas, options: areas.map(([value, label, note]) => ({ value, label: <><strong>{label}</strong> <span className="small">{note}</span></> })) }],
          body: <p className="small">What the role applies to is decided when it is assigned: the whole organization, or one application, group or object.</p>,
          check: v => { v.permissions = v.permissions.filter((x: string) => x.startsWith('*') || v.areas.includes(areaOf(x.split(':')[0]!)) || !areas.some(a => a[0] === areaOf(x.split(':')[0]!))); } },
        { title: 'Permissions', note: 'Select as few as the work needs.', form: [
          { name: 'permissions', label: 'Permissions', type: 'own', parts: true, view: (c: Common) => <Picker name={c.name} value={d.permissions} catalog={catalog} areas={d.areas} /> },
          { name: 'includes', label: 'Include other roles (optional)', type: 'pick', many: true, value: d.includes, from: roleSource(r => r.name !== d.name && r.name !== 'owner'), help: 'Adds everything they allow. When one of them changes, this role changes with it.' } as Field],
          check: v => { v.includes ??= []; if (!v.permissions.length && !v.includes.length) throw wrong('A role needs at least one permission.'); } },
        { title: 'Requests', note: 'People can get a role for a limited time, instead of holding it permanently.', form: [
          { name: 'how', label: 'Besides being assigned', type: 'checks', value: d.how, options: [{ value: 'requestable', label: 'People can request it, and it ends by itself' }, { value: 'emergency', label: 'People can take it at once in an emergency. Administrators are told and review it afterwards' }] },
          { name: 'approvals', label: 'Approvals needed', type: 'number', value: d.approvals, help: 'With 0, whoever requests it gets it at once.' }, { name: 'max_minutes', label: 'Longest duration', unit: 'minutes', type: 'number', min: 1, value: d.max_minutes, help: 'A working day has 480 minutes.' }] },
        { title: 'Review', body: <>
          <Facts list={[['Name', d.title], ['Description', d.description], ['Name in code', <code>{d.name}</code>], d.includes.length > 0 && ['Includes', <>{d.includes.map((x: string) => <Tag key={x}><RoleName of={x} /></Tag>)}</>], ['On request', d.how.length ? [d.how.includes('requestable') && (d.approvals ? 'with ' + d.approvals + ' approval' + (d.approvals === 1 ? '' : 's') : 'without an approval'), d.how.includes('emergency') && 'in an emergency'].filter(Boolean).join(', ') + ', for at most ' + d.max_minutes + ' minutes' : 'No']]} />
          {risky.length > 0 && <p className="warning">This role is powerful: {risky.length === 1 ? 'one of its permissions is' : risky.length + ' of its permissions are'} sensitive{eff.some(x => x.includes('*')) && ', and whole areas grow by themselves'}. Whoever holds it can widen access, see private data or lock people out.</p>}
          {d.how.includes('requestable') && !d.approvals && <p className="warning">Everybody in the organization can get it without approval.</p>}
          {old ? <>{!!old.assignments && (added.length + gone.length > 0) && <p className="warning">It is assigned {many(old.assignments, 'time')}. The change affects everybody who holds it at once.</p>}
            <h3>Added</h3>{added.length ? <Permits of={added} catalog={catalog} /> : <p className="small">Nothing.</p>}<h3>Removed</h3>{gone.length ? <Permits of={gone} catalog={catalog} /> : <p className="small">Nothing.</p>}<More label="Everything it will allow"><Permits of={eff} catalog={catalog} /></More></> : <><h3>It allows</h3><Permits of={eff} catalog={catalog} /></>}</> },
      ];
    }} />
  </>;
}
