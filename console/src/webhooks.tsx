// Webhooks: choosing events by what they mean, trying a webhook, and what it was sent.
import { useState } from 'react';
import { Problem, api, at, brings, can, get, go, p, plain, refresh, useData, type Paged } from './lib';
import type { Delivery, Kind, Webhook } from './types';
import { Events } from './events';
import { Icon } from './icons';
import { ID, Named } from './names';
import { Value, type Common } from './select';
import { Ago, Button, Empty, Facts, Go, Head, Json, Lead, Link, Load, Menu, More, Pages, Panel, Radios, Segments, Table, Tag, Technical, Wait, When, Wizard, act, ask, inspect, many, reveal, sure, toast, type Action } from './ui';

const kinds = async () => (await get<Paged<Kind>>('events')).items;
const byCategory = (l: Kind[]) => { const m = new Map<string, Kind[]>(); for (const k of l) m.set(k.category, [...m.get(k.category) ?? [], k]); return [...m]; };
const count = (n: number) => many(n, 'event');
/** Something chosen in words: an event, or all that begin alike. */
const chosenName = (e: string, all: Kind[]) => all.find(k => k.type === e)?.name ?? 'Everything that begins with “' + e + '”';

export function Webhooks([id, part]: string[]) {
  if (id === 'new') return <Load of={kinds}>{all => <Making all={all} />}</Load>;
  if (id) return <Load of={() => Promise.all([kinds(), get<Webhook>(p`webhooks/${id}`).catch(x => { if (x instanceof Problem && x.status === 404) return undefined; throw x; })])} on={[id]}>{([all, w]) => {
    return !w ? <><Head title="Webhook" up={['Webhooks', 'webhooks']} /><Empty icon="webhooks" title="This webhook does not exist" action={<Go to={['webhooks']}>All webhooks</Go>} /></> : part === 'edit' ? <Making all={all} old={w} /> : <One of={w} all={all} state={part} />;
  }}</Load>;
  return <List />;
}

const Health = ({ of: w }: { of: Webhook }) => !w.enabled ? <Tag>Disabled</Tag> : w.failing ? <Tag tone="bad">{w.failing + ' failing'}</Tag> : <Tag tone="good">Enabled</Tag>;
const What = ({ of: w, all }: { of: Webhook; all: Kind[] }) => w.events.includes('*') ? <>All events</> : <>{count(all.filter(k => w.events.some(e => brings(e, k.type))).length)}</>;
/** What one can do with a webhook, in its row and on its page. */
function doings(w: Webhook): Action[] {
  const path = p`webhooks/${w.id}`;
  return [{ name: 'New signing secret', icon: 'refresh', run: async () => {
    const r = await ask<Webhook>({ title: 'Create a new signing secret', submit: 'Create secret', text: 'For a while messages carry two signatures, one with each secret, so that you can change your receiver without losing any.', form: [{ name: 'overlap', label: 'The old secret also signs for', type: 'select', value: 1440, options: [{ value: 0, label: 'Not any more: it has leaked' }, { value: 60, label: 'An hour' }, { value: 1440, label: 'A day' }, { value: 10080, label: 'A week' }] }], run: v => api('POST', path + '/secret', { overlap_minutes: Number(v.overlap) }) });
    if (r) { await reveal('Signing secret', 'Give it to your receiver. It is not shown again.', r.secret!); refresh(); }
  } }, { name: w.enabled ? 'Disable' : 'Enable', icon: 'power', run: () => act(() => api('PUT', path, { url: w.url, events: w.events, enabled: !w.enabled }), w.enabled ? 'The webhook is disabled.' : 'The webhook is enabled.') },
    { name: 'Delete', icon: 'trash', danger: true, run: async () => { if (await sure('Delete this webhook?', 'Its history goes too, and messages that were not delivered yet are dropped.', 'Delete', () => api('DELETE', path), 'The webhook was deleted.')) { go('webhooks'); refresh(); } } }];
}
const send = (d: Delivery) => act(() => api('POST', p`deliveries/${d.id}/retry`), 'It is being sent again.');

function List() {
  const q = useData(() => Promise.all([get<Paged<Webhook>>('webhooks'), get<Paged<Delivery>>('deliveries'), kinds()])), add = <Go tone="primary" icon="plus" to={['webhooks', 'new']}>Add webhook</Go>;
  const top = <Head title="Webhooks" lead="Tell your own servers when something happens here, such as a new user or a changed role."><Go to={['developers', 'webhooks']} icon="book">How to receive them</Go>{add}</Head>;
  if (!q.data) return <>{top}<Wait on={q} /></>;
  const [hooks, late, all] = q.data;
  return <>{top}
    <Table name="Webhooks" rows={hooks.items} called={w => w.url} none={<Empty icon="webhooks" title="No webhooks yet" action={add}>Add the address of your server, choose the events, and send it a test message.</Empty>} text={w => w.url} menu={w => [{ name: 'Open', icon: 'arrow', to: at('webhooks', w.id) }, { name: 'Edit', icon: 'edit', to: at('webhooks', w.id, 'edit') }, ...doings(w)]}
      cols={[['Endpoint', w => <span className="name"><Link to={['webhooks', w.id]}>{w.url}</Link></span>, w => w.url], ['Events', w => <What of={w} all={all} />], ['Status', w => <Health of={w} />, w => w.failing], ['Created', w => <When at={w.created_at} />, w => w.created_at]]} />
    {late.items.length > 0 && <Panel title="Undelivered messages" note="Webhooks, emails and text messages that are still being retried, or were given up in the last days.">
      <Table name="Deliveries" rows={late.items} cols={[['Message', d => <Lead note={d.kind === 'webhook' ? <Named of={{ type: 'webhook', id: d.target }} /> : d.target}>{({ webhook: 'Webhook', mail: 'Email', email: 'Email', sms: 'Text message' }[d.kind] ?? plain(d.kind))}</Lead>, d => d.kind], ['Created', d => <When at={d.created_at} />, d => d.created_at], ['Attempts', d => d.attempts, d => d.attempts], ['Last error', d => d.error], ['Next attempt', d => d.given_up ? <Tag tone="bad">Given up</Tag> : <Ago at={d.next_at} />],
        ['', d => (!d.given_up || d.kind === 'webhook') && <Button onClick={() => send(d)}>Retry now</Button>]]} /></Panel>}
  </>;
}

// ------------------------------------------------------------------ choosing events

function Chooser({ name, all, value }: { name: string; all: Kind[]; value: string[] }) {
  const [every, whole] = useState(value.includes('*')), [have, set] = useState(value.filter(e => e !== '*')), [q, search] = useState(''), [only, pick] = useState(''), wanted = q.trim().toLowerCase();
  const wide = have.filter(e => !all.some(k => k.type === e)), on = (k: Kind) => have.some(e => brings(e, k.type)), by = (k: Kind) => wide.find(e => brings(e, k.type)), n = all.filter(on).length;
  const hits = all.filter(k => (!only || k.category === only) && (!wanted || (k.name + ' ' + k.when + ' ' + k.type + ' ' + k.category).toLowerCase().includes(wanted)));
  const add = (l: Kind[]) => set([...have, ...l.filter(k => !on(k)).map(k => k.type)]), drop = (l: Kind[]) => set(have.filter(e => !l.some(k => k.type === e)));
  return <><Value name={name} value={every ? ['*'] : have} problem={every || have.length ? undefined : 'Choose at least one event.'} />
    <Radios label="How much" name={name + '-how'} value={every ? 'all' : 'some'} set={v => whole(v === 'all')} of={[{ value: 'some', label: 'Selected events', note: 'Only what you choose below.' }, { value: 'all', label: 'All events', note: 'Also those that are added later.' }]} />
    {!every && <>
      <div className="toolbar spaced"><input type="search" className="grow" aria-label="Search events" placeholder="Search events" value={q} onChange={ev => search(ev.target.value)} onKeyDown={ev => { if (ev.key === 'Enter') ev.preventDefault(); }} />
        <select aria-label="Category" value={only} onChange={ev => pick(ev.target.value)}><option value="">All categories</option>{byCategory(all).map(([c]) => <option key={c}>{c}</option>)}</select></div>
      <div className="row"><span role="status">{n + ' of ' + all.length + ' selected'}</span><Button tone="quiet" disabled={hits.every(on)} onClick={() => add(hits)}>{hits.length === all.length ? 'Select all' : 'Select the ' + hits.length + ' shown'}</Button><Button tone="quiet" disabled={!have.length} onClick={() => set([])}>Clear</Button></div>
      {wide.length > 0 && <ul className="permits">{wide.map(e => <li key={e}><label className="check"><input type="checkbox" checked onChange={() => set(have.filter(x => x !== e))} /><span>{chosenName(e, all)}</span></label><p className="small">Also includes events that are added later.</p></li>)}</ul>}
      {byCategory(hits).map(([c, l]) => { const m = l.filter(on).length; return <details key={c + !!(wanted || only)} className="choices" open={!!wanted || !!only || m > 0}><summary>{c}<span className="small">{m} of {l.length}</span></summary>
        <ul>{l.length > 1 && <li><label className="check"><input type="checkbox" checked={m === l.length} disabled={l.every(by)} ref={el => { if (el) el.indeterminate = m > 0 && m < l.length; }} onChange={() => m === l.length ? drop(l) : add(l)} /><span>All of “{c}”</span></label></li>}
          {l.map(k => <li key={k.type}><label className="check"><input type="checkbox" checked={on(k)} disabled={!!by(k)} onChange={() => on(k) ? drop([k]) : add([k])} /><span>{k.name}{k.sensitive && <> <Tag tone="warn">Security</Tag></>}</span></label><p className="small">{k.when}</p>
            <More label="Example message"><p>The type of the message is <code>{k.type}</code>. This is an example:</p><Json of={k.example} /></More></li>)}</ul></details>; })}
      {!hits.length && <Empty>No event matches your search.</Empty>}</>}</>;
}

function Making({ all, old }: { all: Kind[]; old?: Webhook }) {
  return <>
    <Head title={old ? 'Edit webhook' : 'Add a webhook'} up={old ? [['Webhooks', 'webhooks'], [old.url, 'webhooks', old.id]] : ['Webhooks', 'webhooks']} />
    <Wizard start={{ url: old?.url ?? '', events: old?.events ?? [], enabled: old?.enabled ?? true }} begun={!!old} submit={old ? 'Save changes' : 'Create webhook'} text="Your work on this webhook is not saved." run={async ({ url, events, enabled }) => {
      const w = await api<Webhook>(old ? 'PUT' : 'POST', old ? p`webhooks/${old.id}` : 'webhooks', { url, events, enabled }, undefined, old);
      if (w.secret) await reveal('Signing secret', 'Your receiver needs it to check that a message comes from here. It is not shown again.', w.secret);
      toast(old ? 'The webhook was changed.' : 'The webhook was created. Send it a test message now.');
      go('webhooks', w.id);
      refresh();
    }} steps={d => { const chosen = all.filter(k => d.events.some((e: string) => brings(e, k.type))); return [
      { title: 'Endpoint', note: 'Where your server receives the messages.', form: [{ name: 'url', label: 'Endpoint URL', type: 'url', value: d.url, required: true, placeholder: 'https://example.com/hooks', help: 'Messages arrive as POST requests, signed with a secret that you get at the end.' }] },
      { title: 'Events', note: 'Which events to send.', form: [{ name: 'events', label: 'Events', type: 'own', parts: true, view: (c: Common) => <Chooser name={c.name} all={all} value={d.events} /> }] },
      { title: 'Review', body: <><Facts list={[['Endpoint', d.url], ['Events', d.events.includes('*') ? 'All, also those that are added later' : count(chosen.length)]]} />
        {!d.events.includes('*') && byCategory(chosen).map(([c, l]) => <div key={c}><h3>{c}</h3><ul>{l.map(k => <li key={k.type}>{k.name}{k.sensitive && <> <Tag tone="warn">Security</Tag></>}</li>)}</ul></div>)}
        {(d.events.includes('*') || chosen.some(k => k.sensitive)) && <p className="warning">This includes security events. Messages name people and things by their IDs and never carry passwords or codes, but whoever runs the receiver learns who did what.</p>}
        <More label="How delivery works"><p>A message counts as received when your server answers with a status from 200 to 299. Otherwise it is retried with growing pauses. A message can arrive twice or out of order: its ID stays the same, so that you can tell.</p></More></>, form: [{ name: 'enabled', label: 'Enabled', type: 'check', value: d.enabled }] }]; }} />
  </>;
}

// ------------------------------------------------------------------ one webhook

const states: [string, string][] = [['all', 'All'], ['waiting', 'Pending'], ['delivered', 'Delivered'], ['failed', 'Failed']];
const Result = ({ of: d }: { of: Delivery }) => !d.done_at ? d.attempts ? <Tag tone="warn">Retrying</Tag> : <Tag>Pending</Tag> : d.error ? <Tag tone="bad">Failed</Tag> : <Tag tone="good">Delivered</Tag>;
function One({ of: w, all, state = 'all' }: { of: Webhook; all: Kind[]; state?: string }) {
  const chosen = all.filter(k => w.events.some(e => brings(e, k.type))), about = (d: Delivery) => d.type === 'webhook.test' ? 'Test message' : all.find(k => k.type === d.type)?.name ?? plain(d.type ?? '');
  const test = () => act(() => api('POST', p`webhooks/${w.id}/test`), 'A test message is on its way. Its result appears below in a moment.');
  const show = (d: Delivery) => inspect(about(d), <><Facts list={[['Result', <Result of={d} />], !!d.error && ['Error', d.error], ['Created', <When at={d.created_at} />], ['Attempts', d.attempts], !d.done_at && ['Next attempt', <Ago at={d.next_at} />], !!d.done_at && ['Finished', <When at={d.done_at} />]]} />{!!d.payload && <><h3>Message</h3><Json of={d.payload} /></>}</>);
  return <>
    <Head title={w.url} state={<Health of={w} />} up={['Webhooks', 'webhooks']}><Button icon="send" disabled={!w.enabled} title={w.enabled ? undefined : 'Enable it first'} onClick={test}>Send test</Button><Go to={['webhooks', w.id, 'edit']}>Edit</Go><Menu label="More actions for the webhook" items={doings(w)} /></Head>
    <div className="aside"><div>
      <Panel title="Deliveries" note="Messages of the last 30 days, and what is still pending." actions={<Button tone="quiet" icon="refresh" onClick={refresh}>Refresh</Button>}>
        <div className="toolbar"><Segments label="Result" now={state} list={states.map(([k, name]) => [k, name, at('webhooks', w.id, k)])} /></div>
        <Pages<Delivery> path={p`webhooks/${w.id}/deliveries`} query={{ state: state === 'all' ? '' : state, limit: 25 }} name="Messages" none={<Empty icon="send" title={state === 'all' ? 'Nothing was sent yet' : 'No messages with this result'}>{state === 'all' && 'Send a test to see whether your server receives it.'}</Empty>} cols={[
          ['Event', d => <span className="name">{about(d)}<ID of={d.type} /></span>], ['Result', d => <Lead note={d.error || (!d.done_at && <>next attempt <Ago at={d.next_at} /></>)}><Result of={d} /></Lead>], ['Created', d => <When at={d.created_at} />],
          ['', d => <div className="row"><Button tone="quiet" onClick={() => { show(d); }}>Details</Button><Button onClick={() => send(d)}>{d.done_at ? 'Resend' : 'Retry now'}</Button></div>]]} /></Panel>
      {can('tenant:audit.read') && <Panel title="History"><Events path="audit" query={{ target: 'webhook:' + w.id, limit: 10 }} none="Nothing was changed yet." /></Panel>}
    </div><div><Panel title="Events">{w.events.includes('*') ? <p>All events, also those that are added later.</p> : <>{byCategory(chosen).map(([c, l]) => <More key={c} label={c + ' (' + l.length + ')'}><ul className="bare">{l.map(k => <li key={k.type}><Icon name="ok" /> {k.name}<ID of={k.type} /></li>)}</ul></More>)}</>}<Technical of={{ ID: w.id, Events: w.events }} /></Panel></div></div>
  </>;
}
