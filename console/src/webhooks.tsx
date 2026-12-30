// Webhooks: choosing events by what they mean, trying a webhook, and what it was sent.
import { useState } from 'react';
import { api, at, brings, can, get, go, p, plain, refresh, useData, type Paged } from './lib';
import type { Delivery, Kind, Webhook } from './types';
import { Events } from './account';
import { ID, Named } from './names';
import { Value, type Common } from './select';
import { Ago, Button, Empty, Facts, Head, Json, Link, Load, More, Pages, Panel, Row, Table, Tabs, Tag, Technical, Wait, When, Wizard, act, ask, reveal, sure, toast } from './ui';

const kinds = async () => (await get<Paged<Kind>>('events')).items;
const byCategory = (l: Kind[]) => { const m = new Map<string, Kind[]>(); for (const k of l) m.set(k.category, [...m.get(k.category) ?? [], k]); return [...m]; };
const count = (n: number) => n === 1 ? '1 event' : n + ' events';
/** Something chosen in words: an event, or all that begin alike. */
const chosenName = (e: string, all: Kind[]) => all.find(k => k.type === e)?.name ?? 'All that begin with “' + e + '”';

export function Webhooks([id, part]: string[]) {
  if (id === 'new') return <Load of={kinds}>{all => <Making all={all} />}</Load>;
  if (id) return <Load of={() => Promise.all([kinds(), get<Paged<Webhook>>('webhooks')])} on={[id]}>{([all, l]) => {
    const w = l.items.find(x => x.id === id);
    return !w ? <><Head title="Webhook" up={['Webhooks', 'webhooks']} /><Empty>There is no such webhook.</Empty></> : part === 'edit' ? <Making all={all} old={w} /> : <One of={w} all={all} state={part} />;
  }}</Load>;
  return <List />;
}

const Health = ({ of: w }: { of: Webhook }) => !w.enabled ? <Tag>off</Tag> : w.failing ? <Tag tone="bad">{w.failing + ' waiting after failures'}</Tag> : <Tag tone="good">on</Tag>;
const What = ({ of: w, all }: { of: Webhook; all: Kind[] }) => w.events.includes('*') ? <>everything</> : <>{count(all.filter(k => w.events.some(e => brings(e, k.type))).length)}</>;

function List() {
  const q = useData(() => Promise.all([get<Paged<Webhook>>('webhooks'), get<Paged<Delivery>>('deliveries'), kinds()]));
  const top = <Head title="Webhooks" lead="Your servers are told when something happens here."><Link to={['developers', 'webhooks']}>How to receive them</Link><a className="button primary" href={at('webhooks', 'new')}>New webhook</a></Head>;
  if (!q.data) return <>{top}<Wait on={q} /></>;
  const [hooks, late, all] = q.data;
  return <>{top}
    <Table name="Webhooks" rows={hooks.items} none="There are none." text={w => w.url} cols={[['Address', w => <Link to={['webhooks', w.id]}>{w.url}</Link>, w => w.url], ['Told about', w => <What of={w} all={all} />], ['State', w => <Health of={w} />, w => w.failing], ['Since', w => <When at={w.created_at} />, w => w.created_at],
      ['', w => <Link to={['webhooks', w.id, 'edit']}>Edit</Link>]]} />
    <Panel title="Not delivered" note="Webhooks, mail and text messages that are still to be sent, and those that were given up in the last days.">
      <Table name="Deliveries" rows={late.items} none="Everything has arrived." cols={[['Since', d => <When at={d.created_at} />, d => d.created_at], ['Kind', d => ({ webhook: 'Webhook', mail: 'Email', email: 'Email', sms: 'Text message' }[d.kind] ?? plain(d.kind))], ['To', d => d.kind === 'webhook' ? <Named of={{ type: 'webhook', id: d.target }} /> : d.target], ['Attempts', d => d.attempts, d => d.attempts], ['Last problem', d => d.error], ['Next', d => d.given_up ? <Tag tone="bad">given up</Tag> : <When at={d.next_at} />],
        ['', d => (!d.given_up || d.kind === 'webhook') && <Button onClick={() => act(() => api('POST', p`deliveries/${d.id}/retry`), 'It is sent again now.')}>Send now</Button>]]} /></Panel>
  </>;
}

// ------------------------------------------------------------------ choosing events

function Chooser({ name, all, value }: { name: string; all: Kind[]; value: string[] }) {
  const [every, whole] = useState(value.includes('*')), [have, set] = useState(value.filter(e => e !== '*')), [q, search] = useState(''), [only, pick] = useState(''), wanted = q.trim().toLowerCase();
  const wide = have.filter(e => !all.some(k => k.type === e)), on = (k: Kind) => have.some(e => brings(e, k.type)), by = (k: Kind) => wide.find(e => brings(e, k.type)), n = all.filter(on).length;
  const hits = all.filter(k => (!only || k.category === only) && (!wanted || (k.name + ' ' + k.when + ' ' + k.type + ' ' + k.category).toLowerCase().includes(wanted)));
  const add = (l: Kind[]) => set([...have, ...l.filter(k => !on(k)).map(k => k.type)]), drop = (l: Kind[]) => set(have.filter(e => !l.some(k => k.type === e)));
  return <><Value name={name} value={every ? ['*'] : have} problem={every || have.length ? undefined : 'Choose at least one event.'} />
    <label className="check"><input type="radio" name={name + '-how'} checked={!every} onChange={() => whole(false)} /><span>Only what you choose</span></label>
    <label className="check"><input type="radio" name={name + '-how'} checked={every} onChange={() => whole(true)} /><span>Everything, also what is added later</span></label>
    {!every && <>
      <div className="row"><input type="search" aria-label="Search events" placeholder="Search events, such as “role” or “sign-in”" value={q} onChange={ev => search(ev.target.value)} onKeyDown={ev => { if (ev.key === 'Enter') ev.preventDefault(); }} />
        <select aria-label="Category" value={only} onChange={ev => pick(ev.target.value)}><option value="">Every category</option>{byCategory(all).map(([c]) => <option key={c}>{c}</option>)}</select></div>
      <div className="row"><span role="status">{n + ' of ' + all.length + ' chosen'}</span><Button tone="quiet" disabled={hits.every(on)} onClick={() => add(hits)}>{hits.length === all.length ? 'Choose all' : 'Choose the ' + hits.length + ' shown'}</Button><Button tone="quiet" disabled={!have.length} onClick={() => set([])}>Choose none</Button></div>
      {wide.length > 0 && <ul className="permits">{wide.map(e => <li key={e}><label className="check"><input type="checkbox" checked onChange={() => set(have.filter(x => x !== e))} /><span>{chosenName(e, all)}</span></label><p className="small">Chosen before events had names here. It also brings those that are added later.</p></li>)}</ul>}
      {byCategory(hits).map(([c, l]) => { const m = l.filter(on).length; return <details key={c + !!(wanted || only)} className="choices" open={!!wanted || !!only || m > 0}><summary>{c}<span className="small">{m} of {l.length}</span></summary>
        <ul>{l.length > 1 && <li><label className="check"><input type="checkbox" checked={m === l.length} disabled={l.every(by)} ref={el => { if (el) el.indeterminate = m > 0 && m < l.length; }} onChange={() => m === l.length ? drop(l) : add(l)} /><span>All of “{c}”</span></label></li>}
          {l.map(k => <li key={k.type}><label className="check"><input type="checkbox" checked={on(k)} disabled={!!by(k)} onChange={() => on(k) ? drop([k]) : add([k])} /><span>{k.name}{k.sensitive && <> <Tag tone="warn">security</Tag></>}</span></label><p className="small">{k.when}</p>
            <More label="What arrives"><p>The type of the message is <code>{k.type}</code>. This is an example:</p><Json of={k.example} /></More></li>)}</ul></details>; })}
      {!hits.length && <Empty>No event matches.</Empty>}</>}</>;
}

function Making({ all, old }: { all: Kind[]; old?: Webhook }) {
  return <>
    <Head title={old ? 'Edit webhook' : 'New webhook'} up={old ? [['Webhooks', 'webhooks'], [old.url, 'webhooks', old.id]] : ['Webhooks', 'webhooks']} />
    <Wizard start={{ url: old?.url ?? '', events: old?.events ?? [], enabled: old?.enabled ?? true }} begun={!!old} submit={old ? 'Save the changes' : 'Create the webhook'} text="The webhook you were working on is not saved." run={async ({ url, events, enabled }) => {
      const w = await api<Webhook>(old ? 'PUT' : 'POST', old ? p`webhooks/${old.id}` : 'webhooks', { url, events, enabled });
      if (w.secret) await reveal('The signing secret', 'Your receiver needs it to check that a message comes from here. It is not shown again.', w.secret);
      toast(old ? 'The webhook is changed.' : 'The webhook is made. Send it a test message now.');
      go('webhooks', w.id);
      refresh();
    }} steps={d => { const chosen = all.filter(k => d.events.some((e: string) => brings(e, k.type))); return [
      { title: 'Address', note: 'Where your server takes the messages.', form: [{ name: 'url', label: 'Address', type: 'url', value: d.url, required: true, placeholder: 'https://example.com/hooks', help: 'Messages are sent there with POST, signed with a secret that you get at the end.' }] },
      { title: 'Events', note: 'What it is told about.', form: [{ name: 'events', label: 'Events', type: 'own', parts: true, view: (c: Common) => <Chooser name={c.name} all={all} value={d.events} /> }] },
      { title: 'Review', body: <><Facts list={[['Address', d.url], ['Told about', d.events.includes('*') ? 'everything, also what is added later' : count(chosen.length)]]} />
        {!d.events.includes('*') && byCategory(chosen).map(([c, l]) => <div key={c}><h3>{c}</h3><ul>{l.map(k => <li key={k.type}>{k.name}{k.sensitive && <> <Tag tone="warn">security</Tag></>}</li>)}</ul></div>)}
        {(d.events.includes('*') || chosen.some(k => k.sensitive)) && <p className="warning">Among these are events about security. Messages name people and things by their IDs and never carry passwords or codes, but whoever runs the receiver learns who did what.</p>}
        <More label="How delivery works"><p>A message counts as received when your server answers with a status from 200 to 299. Otherwise it is sent again, with growing pauses. The same message can arrive twice, and messages can arrive in another order: each has an ID of its own that stays the same.</p></More></>, form: [{ name: 'enabled', label: 'On', type: 'check', value: d.enabled }] }]; }} />
  </>;
}

// ------------------------------------------------------------------ one webhook

const states: [string, string][] = [['', 'All'], ['waiting', 'Waiting'], ['delivered', 'Delivered'], ['failed', 'Given up']];
function One({ of: w, all, state = '' }: { of: Webhook; all: Kind[]; state?: string }) {
  const chosen = all.filter(k => w.events.some(e => brings(e, k.type)));
  const test = () => act(() => api('POST', p`webhooks/${w.id}/test`), 'A test message is on its way. Its result stands in the history in a moment.');
  const toggle = () => act(() => api('PUT', p`webhooks/${w.id}`, { url: w.url, events: w.events, enabled: !w.enabled }), w.enabled ? 'The webhook is switched off.' : 'The webhook is switched on.');
  const renew = async () => {
    const r = await ask<Webhook>({ title: 'New signing secret', submit: 'Make a new one', text: 'For a while messages carry two signatures, one with each secret, so that your receiver can be changed without losing any.', form: [{ name: 'overlap', label: 'The old one also signs for', type: 'select', value: 1440, options: [{ value: 0, label: 'no longer: it has leaked' }, { value: 60, label: 'an hour' }, { value: 1440, label: 'a day' }, { value: 10080, label: 'a week' }] }], run: v => api('POST', p`webhooks/${w.id}/secret`, { overlap_minutes: Number(v.overlap) }) });
    if (r) { await reveal('The new signing secret', 'Give it to your receiver. It is not shown again.', r.secret!); refresh(); }
  };
  const remove = async () => { if (await sure('Remove this webhook?', 'Its history goes too, and messages that were not delivered yet are dropped.', 'Remove', () => api('DELETE', p`webhooks/${w.id}`), 'The webhook is removed.')) go('webhooks'); };
  return <>
    <Head name={w.url} title={<>{w.url} <Health of={w} /></>} up={['Webhooks', 'webhooks']}><a className="button primary" href={at('webhooks', w.id, 'edit')}>Edit</a><Button disabled={!w.enabled} title={w.enabled ? undefined : 'Switch it on first.'} onClick={test}>Send a test</Button><Button onClick={renew}>New secret</Button><Button onClick={toggle}>{w.enabled ? 'Switch off' : 'Switch on'}</Button><Button tone="danger" onClick={remove}>Remove</Button></Head>
    <Panel title="Told about">{w.events.includes('*') ? <p>Everything, also what is added later.</p> : <><p>{count(chosen.length)}</p>{byCategory(chosen).map(([c, l]) => <More key={c} label={c + ' (' + l.length + ')'}><ul>{l.map(k => <li key={k.type}>{k.name}<ID of={k.type} /></li>)}</ul></More>)}</>}<Technical of={{ ID: w.id, Events: w.events }} /></Panel>
    <Panel title="History" note="What it was sent in the last 30 days, and what waits." actions={<Button onClick={refresh}>Look again</Button>}>
      <Tabs now={state || 'all'} list={states.map(([k, name]) => [name, 'webhooks', w.id, k || 'all'])} />
      <Pages<Delivery> path={p`webhooks/${w.id}/deliveries`} query={{ state: state === 'all' ? '' : state, limit: 25 }} name="Messages" none={state && state !== 'all' ? 'There are none like this.' : 'It was not sent anything yet.'} cols={[
        ['When', d => <When at={d.created_at} />], ['About', d => d.type === 'webhook.test' ? 'A test' : <>{all.find(k => k.type === d.type)?.name ?? plain(d.type ?? '')}<ID of={d.type} /></>], ['Result', d => !d.done_at ? d.attempts ? <Tag tone="warn">waiting after {d.attempts === 1 ? 'a failure' : d.attempts + ' failures'}</Tag> : <Tag>waiting</Tag> : d.error ? <Tag tone="bad">given up</Tag> : <Tag tone="good">delivered</Tag>],
        ['Details', d => <>{d.error && <p className="error-text">{d.error}</p>}{!d.done_at && <p className="small">Next attempt <Ago at={d.next_at} />, attempts so far: {d.attempts}</p>}{!!d.payload && <More label="What was sent"><Json of={d.payload} /></More>}</>],
        ['', d => <Row><Button onClick={() => act(() => api('POST', p`deliveries/${d.id}/retry`), 'It is sent again now.')}>{d.done_at ? 'Send again' : 'Send now'}</Button></Row>]]} /></Panel>
    {can('tenant:audit.read') && <Panel title="Changes"><Events path="audit" query={{ target: 'webhook:' + w.id, limit: 10 }} none="Nothing yet." /></Panel>}
  </>;
}
