// What the console and the account page have in common: loading who is here, following the address, colors.
import { useEffect, useRef, useState, type RefObject } from 'react';
import { Icon } from './icons';
import { busy, get, refresh, rounds, route, unsaved, whoami } from './lib';
import type { Me } from './types';

export type Shell = { place: string[]; address: string; error?: Error; main: RefObject<HTMLElement | null> };
/** Where the address leads. The person is loaded anew with every page: their rights and sign-in methods can have changed. */
export function useShell(moved: () => void): Shell {
  const [place, move] = useState(route), [error, fail] = useState<Error>(), main = useRef<HTMLElement>(null), first = useRef(true), round = rounds.use(), address = place.join('/');
  useEffect(() => {
    // Also when the same address is chosen again: then its data is loaded anew.
    let shown = location.hash;
    const go = async () => {
      const wanted = location.hash;
      if (unsaved.ask && wanted !== shown) {
        history.replaceState(null, '', shown || '#');
        if (await unsaved.ask()) { delete unsaved.ask; location.hash = wanted; }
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
    moved();
    main.current?.focus({ preventScroll: true });
    scrollTo(0, 0);
  }, [address]);
  return { place, address, error, main };
}

export const Skip = ({ to }: { to: RefObject<HTMLElement | null> }) => <a className="skip" href="#main" onClick={ev => { ev.preventDefault(); to.current!.focus(); }}>Skip to the content</a>;

const themes = { system: 'As the system', light: 'Light', dark: 'Dark' };
/** Kept in the browser, besides the application that sent somebody to their account (hosted.tsx). */
const kept = () => { try { return localStorage.getItem('theme') ?? 'system'; } catch { return 'system'; } };
const dress = (t: string) => { if (t === 'system') delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = t; };
dress(kept());
export function Theme() {
  const [t, set] = useState(kept);
  return <label className="theme"><Icon name="theme" /><span className="sr">Colors</span><select value={t} onChange={ev => { const v = ev.target.value; try { localStorage.setItem('theme', v); } catch { /* not kept, then */ } dress(v); set(v); }}>{Object.entries(themes).map(([k, name]) => <option key={k} value={k}>{name}</option>)}</select></label>;
}
