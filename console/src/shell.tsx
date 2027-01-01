// What the console and the account page have in common: the frame around a page, loading who is here,
// following the address, and colors.
import { useEffect, useRef, useState, type ReactNode, type RefObject } from 'react';
import { Icon, type IconName } from './icons';
import { base, busy, called, get, me, refresh, rounds, route, speak, tenant, unsaved, whoami } from './lib';
import type { Me } from './types';
import { Avatar, Dialogs, Guard, attempt, Menu, Tips, Toasts, type Action } from './ui';
import { autonym, lang, languages, tr } from './i18n.ts';

export type Shell = { place: string[]; address: string; error?: Error; main: RefObject<HTMLElement | null> };
/** Where the address leads. The person is loaded anew with every page: their rights and sign-in methods can have changed. */
export function useShell(): Shell {
  const [place, move] = useState(route), [error, fail] = useState<Error>(), main = useRef<HTMLElement>(null), first = useRef(true), round = rounds.use(), address = place.join('/');
  useEffect(() => {
    // Also when the same address is chosen again: then its data is loaded anew.
    let shown = location.hash, asking = false;
    const go = async () => {
      const wanted = location.hash;
      if (unsaved.ask && wanted !== shown) {
        history.replaceState(null, '', shown || '#');
        if (asking) return; // one question at a time
        asking = true;
        const leave = await unsaved.ask();
        asking = false;
        if (leave) { delete unsaved.ask; location.hash = wanted; }
        return;
      }
      shown = wanted;
      const to = route();
      move(old => { if (old.join('/') === to.join('/')) refresh(); return to; });
    };
    addEventListener('hashchange', go);
    return () => removeEventListener('hashchange', go);
  }, []);
  useEffect(() => {
    busy.set(busy.now + 1);
    get<Me>('me').then(v => { whoami.set(v); fail(undefined); }, fail).finally(() => busy.set(busy.now - 1));
  }, [address, round]);
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    for (const d of document.querySelectorAll<HTMLDialogElement>('dialog[open]')) d.close(); // they belong to the page before
    main.current?.focus({ preventScroll: true });
    scrollTo(0, 0);
  }, [address]);
  return { place, address, error, main };
}

/** Two small choices about looks are kept in the browser, besides the application that sent somebody to their account (hosted.tsx). */
const kept = (k: string) => { try { return localStorage.getItem(k); } catch { return null; } };
const keep = (k: string, v?: string) => { try { if (v) localStorage.setItem(k, v); else localStorage.removeItem(k); } catch { /* not kept, then */ } };
const themes: [string, string, IconName][] = [['system', tr`System`, 'system'], ['light', tr`Light`, 'light'], ['dark', tr`Dark`, 'dark']];
const dress = (name: 'theme' | 'side', v?: string | null) => { if (v) document.documentElement.dataset[name] = v; else delete document.documentElement.dataset[name]; };
dress('theme', kept('theme'));
dress('side', kept('side'));

export type Entry = { icon: IconName; name: string; to: string; now: boolean };
/** The frame: where one is and can go at the left, who one is below that, and the page. */
export function Frame({ shell: { address, main }, home, note, logo, nav, find, items, extra, children }: { shell: Shell; home: string; note: string; logo: ReactNode; nav: [string, Entry[]][]; find?: () => void; /** For the menu of the person, before signing out. */ items: (Action | [string, Action[]] | false)[]; extra?: ReactNode; children: ReactNode }) {
  const [open, unfold] = useState(false), [slim, narrow] = useState(kept('side') === 'slim'), [theme, set] = useState(kept('theme') ?? 'system'), side = useRef<HTMLElement>(null), menu = useRef<HTMLButtonElement>(null), waiting = busy.use(), u = me().user;
  const fold = () => { const v = document.documentElement.dataset.side ? undefined : 'slim'; keep('side', v); dress('side', v); narrow(!!v); };
  useEffect(() => { unfold(false); }, [address]);
  useEffect(() => {
    if (open) side.current!.querySelector<HTMLElement>('a')?.focus();
    const key = (ev: KeyboardEvent) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key === 'b' && !(ev.target as Element).closest?.('textarea, input, dialog')) { ev.preventDefault(); fold(); }
      if (ev.key === 'Escape' && open && !document.querySelector('.menu:popover-open')) { unfold(false); menu.current!.focus(); }
    };
    addEventListener('keydown', key);
    return () => removeEventListener('keydown', key);
  }, [open]);
  // Where the focus was can be gone after something was deleted: then it is at the page, and not at the very top.
  const last = useRef<Element>(null);
  useEffect(() => {
    const note = (ev: FocusEvent) => { last.current = ev.target as Element; };
    addEventListener('focusin', note);
    return () => removeEventListener('focusin', note);
  }, []);
  useEffect(() => { if (!waiting && document.activeElement === document.body && last.current && !last.current.isConnected) main.current!.focus({ preventScroll: true }); }, [waiting]);
  const brand = <a className="home" href="#" data-tip={slim ? tenant : undefined}>{logo}<span><strong>{tenant}</strong><small>{note}</small></span></a>;
  return <>
    <a className="skip" href="#main" onClick={ev => { ev.preventDefault(); main.current!.focus(); }}>{tr`Skip to the content`}</a>
    <header id="top"><button ref={menu} id="menu" type="button" className="quiet icon-only" aria-expanded={open} aria-controls="side" onClick={() => unfold(!open)}><Icon name="menu" /><span className="sr">{tr`Menu`}</span></button>{brand}{find && <button type="button" className="quiet icon-only" aria-label={tr`Search`} onClick={find}><Icon name="search" /></button>}</header>
    <aside id="side" ref={side} aria-label={tr`Navigation`} className={open ? 'open' : undefined}>
      <div className="who-for">{brand}<button id="slim" type="button" className="quiet icon-only" aria-label={slim ? tr`Widen the sidebar` : tr`Narrow the sidebar`} aria-pressed={slim} data-tip={slim ? tr`Widen the sidebar (Ctrl B)` : tr`Narrow the sidebar (Ctrl B)`} onClick={fold}><Icon name="sidebar" /></button></div>
      {find && <button type="button" className="find" data-tip={slim ? tr`Search (Ctrl K)` : undefined} onClick={() => { unfold(false); find(); }}><Icon name="search" /><span>{tr`Search or go to`}</span><kbd>{tr`Ctrl K`}</kbd></button>}
      <nav id="nav" aria-label={home}>{nav.map(([title, list]) => <div key={title}>{title && <h2>{title}</h2>}<ul>{list.map(x => <li key={x.name}><a href={x.to} aria-current={x.now ? 'page' : undefined} data-tip={slim ? x.name : undefined}><Icon name={x.icon} /><span>{x.name}</span></a></li>)}</ul></div>)}</nav>
      <div id="who" className="side-foot">{extra}
        <Menu label={tr`Your account and settings`} className="self" end={false} button={<><Avatar name={u.name || called(u)} /><span><b>{u.name || called(u)}</b>{u.email && u.email !== u.name && <small>{u.email}</small>}</span><Icon name="updown" /></>}
          items={[...items, [tr`Theme`, themes.map(([k, name, icon]) => ({ name, icon, on: theme === k, run: () => { const v = k === 'system' ? undefined : k; keep('theme', v); dress('theme', v); set(k); } }))], languages.length > 1 && [tr`Language`, languages.map(k => ({ name: autonym(k), on: k === lang, run: () => attempt(() => speak(k)) }))], [tr`Session`, [{ name: tr`Sign out`, icon: 'leave', run: () => { location.href = base + '/oauth/logout'; } }]]]} /></div>
    </aside>
    <div id="scrim" onClick={() => unfold(false)} />
    <main id="main" ref={main} tabIndex={-1} inert={open} aria-busy={waiting > 0 || undefined}><Guard key={address}>{children}</Guard></main>
    <Toasts /><Dialogs /><Tips />
  </>;
}
