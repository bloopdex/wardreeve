// Roles: what they permit in words, who holds them, and making one step by step.
import { useState, type ReactNode } from 'react';
import { at, api, base, can, canAll, get, go, grants, isID, kindWord, p, plain, refresh, slug, technical, useData, wrong, type Paged } from './lib';
import type { AssignmentRow, Permission, RoleRow, SoDRule } from './types';
import { Events, Source } from './account';
import { ID, Named, RoleName, Thing } from './names';
import { Value, roles as roleSource, type Common } from './select';
import { Button, Copyable, Empty, Facts, Head, Link, Load, More, Pages, Panel, Table, Tag, Technical, Wait, When, Wizard, askThen, sure, sureThen, toast, type Field } from './ui';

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

const About = ({ of: x }: { of: Permission }) => <More label="More"><p>About {x.resource.toLowerCase()}. It counts where the role is given: {x.scopes.map(placeWord).join(', or ')}.{x.constraint && ' ' + x.constraint}{x.relations && x.relations.length > 0 && ' Without a role, people can do this who are ' + x.relations.map(r => plain(r).toLowerCase()).join(' or ') + '.'}</p><ID of={x.id} /></More>;
const group = <T,>(l: T[], by: (x: T) => string) => { const m = new Map<string, T[]>(); for (const x of l) { const k = by(x); m.set(k, [...m.get(k) ?? [], x]); } return [...m]; };

/** What a list of permissions allows, by category and in words. */
export function Permits({ of, catalog }: { of: string[]; catalog: Permission[] }) {
  const stars = of.filter(x => x.includes('*')), known = catalog.filter(x => of.includes(x.id)), rest = of.filter(x => !x.includes('*') && !catalog.some(c => c.id === x));
  if (!of.length) return <Empty>Nothing.</Empty>;
  return <>{stars.length > 0 && <ul className="permits">{stars.map(x => <li key={x}><strong>{star(x, catalog)}</strong> <Tag tone="warn">sensitive</Tag><p className="small">{starNote}</p><ID of={x} /></li>)}</ul>}
    {group(known, x => x.category).map(([c, l]) => <div key={c}><h3>{c}</h3><ul className="permits">{l.map(x => <li key={x.id}><strong>{x.name}</strong>{x.sensitive && <> <Tag tone="warn">sensitive</Tag></>}<p className="small">{x.description}</p><About of={x} /></li>)}</ul></div>)}
    {rest.length > 0 && <div><h3>Not in use now</h3><p className="small">No application with published policies knows these. They count again when one does.</p><ul className="permits">{rest.map(x => <li key={x}>{plain(x.split(':')[1] ?? x)} – {kindWord(x.split(':')[0]!)}<ID of={x} /></li>)}</ul></div>}</>;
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
    <div className="row"><input type="search" aria-label="Search permissions" placeholder="Search permissions, such as “webhooks” or “read”" value={q} onChange={ev => search(ev.target.value)} onKeyDown={ev => { if (ev.key === 'Enter') ev.preventDefault(); }} /><span role="status">{count === 1 ? '1 is chosen' : count + ' are chosen'}</span>{count > 0 && <Button tone="quiet" onClick={() => set([])}>Choose none</Button>}</div>
    {shown.map(([c, l]) => { const n = l.filter(x => have.includes(x.id) || by(x.id)).length; return <details key={c + !!wanted} className="choices" open={!!wanted || n > 0 || shown.length < 3}><summary>{c}<span className="small">{n} of {l.length}</span></summary>
      <ul>{l.map(x => box(x.id, <>{x.name}{x.sensitive && <> <Tag tone="warn">sensitive</Tag></>}</>, x.description, <About of={x} />))}</ul></details>; })}
    {stars.length > 0 && <details className="choices" open={stars.some(x => have.includes(x))}><summary>Whole areas<span className="small">{stars.filter(x => have.includes(x)).length} of {stars.length}</span></summary><ul>{stars.map(x => box(x, <>{star(x, catalog)} <Tag tone="warn">sensitive</Tag></>, starNote))}</ul></details>}
    {others.length > 0 && <details className="choices" open><summary>Not in use now<span className="small">{others.length}</span></summary><ul>{others.map(x => box(x, plain(x.split(':')[1] ?? x), 'About ' + kindWord(x.split(':')[0]!) + '. No application with published policies knows it.'))}</ul></details>}
    {!shown.length && !stars.length && <Empty>No permission matches “{q}”.</Empty>}</>;
}

const catalogOf = async () => (await get<Paged<Permission>>('permissions/catalog')).items;

export function Roles([name, part]: string[]) {
  if (name === 'new') return <Making from={part} />;
  if (name && part === 'edit') return <Making name={name} />;
  return name ? <OneRole name={name} /> : <List />;
}

function List() {
  const q = useData(() => Promise.all([get<Paged<RoleRow>>('roles'), catalogOf(), can('tenant:access.read') ? get<Paged<SoDRule>>('sod-rules') : { items: [] as SoDRule[] }]));
  if (!q.data) return <><Head title="Roles" /><Wait on={q} /></>;
  const [{ items: roles }, catalog, { items: rules }] = q.data, write = canAll('tenant:roles.write');
  const rule = () => askThen({
    title: 'New rule', run: v => api('POST', 'sod-rules', v), done: 'The rule holds from now on.', text: 'For example: whoever enters payments may not approve them.',
    form: [{ name: 'name', label: 'Name', required: true, max: 200 }, { name: 'roles', label: 'Roles that this is about', type: 'pick', from: roleSource(), many: true, required: true }, { name: 'max_held', label: 'One person holds at most', type: 'number', min: 1, value: 1 }],
  });
  const summary = (r: RoleRow) => r.effective.includes('*:*') ? <Tag tone="warn">everything</Tag> : <>{group(catalog.filter(x => r.effective.some(h => grants(h, x.id))), x => x.category).map(([c, l]) => <Tag key={c}>{c} {l.length}</Tag>)}</>;
  return <>
    <Head title="Roles" lead="A role is a set of permissions with a name. It is given to a person or a group, for the whole organization or for one thing, and reaches down to what lies inside.">{write && <a className="button primary" href={at('roles', 'new')}>New role</a>}</Head>
    <Table name="Roles" rows={roles} text={r => titleOf(r) + ' ' + r.name + ' ' + r.description} cols={[
      ['Role', r => <><Link to={['roles', r.name]}>{titleOf(r)}</Link> {r.builtin && <Tag>built in</Tag>}{r.settings.requestable && <Tag>can be asked for</Tag>}{r.settings.emergency && <Tag tone="warn">emergency</Tag>}<div className="small">{r.description}</div></>, titleOf],
      ['Allows', summary, r => r.effective.length], ['Given', r => r.assignments === undefined ? '–' : r.assignments ? <Link to={['assignments', 'role', r.name]}>{r.assignments === 1 ? 'once' : r.assignments + ' times'}</Link> : 'to nobody', r => r.assignments ?? 0]]} />
    <Panel title="Roles that do not go together" note="A rule says how many of its roles one person may hold at the same time (separation of duties). Assignments and requests that would break it are refused." actions={write && <Button onClick={rule}>New rule</Button>}>
      <Table name="Rules" rows={rules} none="There are no rules." cols={[['Rule', r => r.name], ['Roles', r => <>{r.roles.map(x => <Tag key={x}><RoleName of={x} link /></Tag>)}</>], ['One person holds at most', r => r.max_held],
        ['', r => write && <Button tone="danger" onClick={() => sureThen('Remove this rule?', 'People can then hold the roles of “' + r.name + '” together.', 'Remove', () => api('DELETE', p`sod-rules/${r.id}`), 'The rule is gone.')}>Remove</Button>]]} />
    </Panel>
  </>;
}

function OneRole({ name }: { name: string }) {
  const q = useData(() => Promise.all([get<Paged<RoleRow>>('roles'), catalogOf(), can('tenant:access.read') ? get<Paged<SoDRule>>('sod-rules') : { items: [] as SoDRule[] }]), name), dev = technical.use();
  if (!q.data) return <><Head title={plain(name)} up={['Roles', 'roles']} /><Wait on={q} /></>;
  const [{ items: roles }, catalog, { items: rules }] = q.data, r = roles.find(x => x.name === name), write = canAll('tenant:roles.write');
  if (!r) return <><Head title={plain(name)} up={['Roles', 'roles']} /><Empty>There is no such role.</Empty></>;
  const s = r.settings, title = titleOf(r), parts = roles.filter(x => x.includes.includes(name)), mine = rules.filter(x => x.roles.includes(name)), allowed = catalog.filter(x => r.effective.some(h => grants(h, x.id)));
  const spots = [...new Set(allowed.flatMap(x => x.scopes))], given = r.assignments ?? 0;
  const remove = async () => { if (await sure('Delete “' + title + '”?', 'Nobody holds it, so nobody loses anything.', 'Delete', () => api('DELETE', p`roles/${name}`), 'The role is deleted.')) go('roles'); };
  return <>
    <Head name={title} title={<>{title} {r.builtin && <Tag>built in</Tag>}</>} up={['Roles', 'roles']} lead={r.description}>
      {can('tenant:access.write') && <a className="button primary" href={at('assignments', 'role', name)}>Give it to somebody</a>}
      {write && !r.builtin && <a className="button" href={at('roles', name, 'edit')}>Edit</a>}{write && name !== 'owner' && <a className="button" href={at('roles', 'new', name)}>Duplicate</a>}
      {write && !r.builtin && <Button tone="danger" disabled={given > 0 || parts.length > 0} title={given > 0 ? 'Somebody holds it: take it away from them first.' : parts.length ? 'Another role contains it.' : undefined} onClick={remove}>Delete</Button>}</Head>
    {r.builtin && <p className="small">Built-in roles cannot be changed. Duplicate it to make one of your own from it.</p>}
    {write && !r.builtin && (given > 0 || parts.length > 0) && <p className="small">It can be deleted once nobody holds it and no other role contains it.</p>}
    <div className="split"><div>
      <Panel title="What it permits">{r.includes.length > 0 && <p>Contains everything of {r.includes.map((x, i) => <span key={x}>{i > 0 && ', '}<RoleName of={x} link /></span>)}.</p>}<Permits of={r.effective} catalog={catalog} /></Panel>
    </div><div>
      <Panel title="Where it can be given"><Facts list={[['Useful for', r.effective.includes('*:*') ? 'everything' : spots.map(placeWord).join(', ') || 'nothing at present'], parts.length > 0 && ['Part of', <>{parts.map(x => <Tag key={x.name}><RoleName of={x.name} link /></Tag>)}</>], mine.length > 0 && ['Not together with', <>{[...new Set(mine.flatMap(x => x.roles))].filter(x => x !== name).map(x => <Tag key={x}><RoleName of={x} link /></Tag>)}</>]]} /></Panel>
      <Panel title="Asking for it">{s.requestable || s.emergency ? <><Facts list={[s.requestable && ['On request', s.approvals ? s.approvals + (s.approvals === 1 ? ' approval is needed' : ' approvals are needed') : <Tag tone="warn">without an approval</Tag>], s.emergency && ['In an emergency', 'at once, and somebody looks at it afterwards'], ['For at most', (s.max_minutes ?? 0) >= 60 ? Math.round((s.max_minutes ?? 0) / 6) / 10 + ' hours' : s.max_minutes + ' minutes']]} />
        {s.requestable && <More label="A link with which people ask for it"><Copyable label="Link" text={location.origin + new URL(base, location.href).pathname + '/account/#access/ask/' + name} /></More>}</> : <p>People cannot ask for it; somebody has to give it.</p>}</Panel>
      {(dev || !r.builtin) && <Panel title="For your code"><Facts list={[['Name in tokens and policies', <code>{r.name}</code>]]} /><Technical of={{ Permissions: r.permissions, Effective: r.effective, Settings: r.settings }} /></Panel>}
    </div></div>
    {can('tenant:access.read') && <Panel title="Who has it" actions={<Link to={['assignments', 'role', name]}>Manage</Link>}><Holders name={name} /></Panel>}
    {can('tenant:audit.read') && <Panel title="History" note="Changes to the role itself."><Events path="audit" query={{ target: 'role:' + name, limit: 10 }} none="It was not changed since the log began." /></Panel>}
  </>;
}
const Holders = ({ name }: { name: string }) => <Pages<AssignmentRow> path="assignments" query={{ role: name, limit: 50 }} name="Who has it" none="Nobody has it." cols={[['Who', a => <Named of={a.subject} />], ['Where', a => <Thing of={a.scope} />], ['Until', a => <When at={a.expires_at} none="always" />], ['From', a => <Source of={a.source} />]]} />;

// ------------------------------------------------------------------ making and changing one

function Making({ name, from }: { name?: string; from?: string }) {
  return <Load of={() => Promise.all([get<Paged<RoleRow>>('roles').then(x => x.items), catalogOf()])} on={[name, from]}>{([roles, catalog]) => {
    const r = roles.find(x => x.name === (name ?? from));
    if (name && (!r || r.builtin)) return <><Head title="Role" up={['Roles', 'roles']} /><Empty>{r ? 'Built-in roles cannot be changed.' : 'There is no such role.'}</Empty></>;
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
    <Head title={old ? 'Edit “' + titleOf(old) + '”' : 'New role'} up={old ? [['Roles', 'roles'], [titleOf(old), 'roles', old.name]] : ['Roles', 'roles']} />
    <Wizard start={start} begun={!!old} submit={old ? 'Save the changes' : 'Create the role'} text="The role you were working on is not saved." run={async d => {
      const requestable = d.how.includes('requestable'), emergency = d.how.includes('emergency');
      await api('PUT', p`roles/${d.name}`, { description: d.description, permissions: d.permissions, includes: d.includes,
        settings: { ...(d.title !== plain(d.name) && { title: d.title }), ...((requestable || emergency) && { requestable, approvals: requestable ? d.approvals : 0, max_minutes: d.max_minutes, emergency }) } });
      toast(old ? 'The role is changed, for everybody who holds it.' : 'The role is made. Now give it to somebody.');
      go('roles', d.name);
      refresh();
    }} steps={d => {
      const eff = effective(d), was = old ? effective({ permissions: old.permissions, includes: old.includes }) : [], added = eff.filter(x => !was.some(h => grants(h, x))), gone = was.filter(x => !eff.some(h => grants(h, x)));
      const risky = eff.filter(x => x.includes('*') || catalog.some(c => c.id === x && c.sensitive));
      return [
        { title: 'Purpose', note: 'Name it after what people do, such as “Support team”.', form: [
          { name: 'title', label: 'Name', required: true, max: 100, value: d.title }, { name: 'description', label: 'What is it for?', type: 'textarea', rows: 2, max: 500, value: d.description, help: 'People see this when they choose or ask for a role.' },
          !old && !like && { name: 'like', label: 'Start from', type: 'select', value: d.like, options: [{ value: '', label: 'nothing' }, ...roles.filter(r => r.name !== 'owner').map(r => ({ value: r.name, label: titleOf(r) + (r.description ? ' – ' + r.description : '') }))], help: 'Takes over the permissions of another role. You change them in the next steps.' },
          !old && { name: 'short', label: 'Short name for code (optional)', value: d.name, help: 'Policies and tokens name the role by it. It is made from the name if you leave it empty, and cannot be changed later.' }],
          check: v => {
            if (!old) {
              v.name = v.short || slug(v.title);
              if (!v.name || isID(v.name)) throw wrong('Give it a name with letters.');
              if (roles.some(r => r.name === v.name)) throw wrong('There is already a role with the short name “' + v.name + '”. Choose another name.');
              const l = roles.find(r => r.name === v.like);
              if (l && v.like !== d.like) Object.assign(v, { permissions: l.permissions, includes: l.includes, areas: inAreas(l.permissions) });
            }
          } },
        { title: 'Scope', note: 'What is the role about? You see only the permissions that belong to what you choose here.', form: [
          { name: 'areas', label: 'It is about', type: 'checks', value: d.areas, options: areas.map(([value, label, note]) => ({ value, label: <><strong>{label}</strong> <span className="small">{note}</span></> })) }],
          body: <p className="small">Where the role counts is decided when it is given: for the whole organization, or for one application, group or object.</p>,
          check: v => { v.permissions = v.permissions.filter((x: string) => x.startsWith('*') || v.areas.includes(areaOf(x.split(':')[0]!)) || !areas.some(a => a[0] === areaOf(x.split(':')[0]!))); } },
        { title: 'Permissions', note: 'Give as little as the work needs.', form: [
          { name: 'permissions', label: 'Permissions', type: 'own', parts: true, view: (c: Common) => <Picker name={c.name} value={d.permissions} catalog={catalog} areas={d.areas} /> },
          { name: 'includes', label: 'Also everything of these roles (optional)', type: 'pick', many: true, value: d.includes, from: roleSource(r => r.name !== d.name && r.name !== 'owner'), help: 'When one of them changes, this role changes with it.' } as Field],
          check: v => { v.includes ??= []; if (!v.permissions.length && !v.includes.length) throw wrong('A role needs at least one permission.'); } },
        { title: 'Asking for it', note: 'People can hold a role for a limited time instead of always.', form: [
          { name: 'how', label: 'How people get it, besides being given it', type: 'checks', value: d.how, options: [{ value: 'requestable', label: 'They can ask for it, and it ends by itself' }, { value: 'emergency', label: 'In an emergency they can take it at once; administrators are told and look at it afterwards' }] },
          { name: 'approvals', label: 'Approvals needed for a request', type: 'number', value: d.approvals, help: 'With 0, whoever asks gets it at once.' }, { name: 'max_minutes', label: 'Longest time in minutes', type: 'number', min: 1, value: d.max_minutes, help: 'A working day has 480.' }] },
        { title: 'Review', body: <>
          <Facts list={[['Name', d.title], ['For', d.description], ['Short name for code', <code>{d.name}</code>], d.includes.length > 0 && ['Contains the roles', <>{d.includes.map((x: string) => <Tag key={x}><RoleName of={x} /></Tag>)}</>], ['Asking for it', d.how.length ? [d.how.includes('requestable') && (d.approvals ? 'with ' + d.approvals + ' approval' + (d.approvals === 1 ? '' : 's') : 'without an approval'), d.how.includes('emergency') && 'in an emergency'].filter(Boolean).join(', ') + ', for at most ' + d.max_minutes + ' minutes' : 'not possible']]} />
          {risky.length > 0 && <p className="warning">This role is powerful: {risky.length === 1 ? 'one of its permissions is' : risky.length + ' of its permissions are'} sensitive{eff.some(x => x.includes('*')) && ', and whole areas grow by themselves'}. Whoever holds it can widen access, see private data or lock people out.</p>}
          {d.how.includes('requestable') && !d.approvals && <p className="warning">Everybody in the organization can take it without anybody agreeing.</p>}
          {old ? <>{!!old.assignments && (added.length + gone.length > 0) && <p className="warning">It is given {old.assignments === 1 ? 'once' : old.assignments + ' times'}. Everybody who holds it is affected at once.</p>}
            <h3>New in it</h3>{added.length ? <Permits of={added} catalog={catalog} /> : <p className="small">Nothing.</p>}<h3>No longer in it</h3>{gone.length ? <Permits of={gone} catalog={catalog} /> : <p className="small">Nothing.</p>}<More label="Everything it permits then"><Permits of={eff} catalog={catalog} /></More></> : <><h3>It permits</h3><Permits of={eff} catalog={catalog} /></>}</> },
      ];
    }} />
  </>;
}
