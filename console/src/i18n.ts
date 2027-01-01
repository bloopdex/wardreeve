// The language of the page. The server says which one it is and where its texts are (docs/adr/049).
// tr`Save ${name}` looks for "Save {0}"; what is not there stays English.
import { createElement, Fragment, isValidElement, type ReactNode } from 'react';

const root = typeof document === 'undefined' ? undefined : document.documentElement;
export const lang = root?.lang || 'en';
export const rtl = root?.dir === 'rtl';
/** For dates and numbers. Arabic has the digits that codes, addresses and ports are written with. */
export const locale = lang === 'ar' ? 'ar-u-nu-latn' : lang;

export type Messages = Record<string, string>;
let messages: Messages = {};
/** Takes the texts of a language. Only tests need it: a page loads its own. */
export const use = (m: Messages) => { messages = m; };
const from = root?.dataset.texts;
if (from) try { const r = await fetch(from); if (r.ok) messages = await r.json(); } catch { /* English is better than nothing */ }

/** Puts values into a text. In a language from right to left, each keeps its own direction. */
function put(text: string, args: readonly unknown[], isolate = rtl): string | ReactNode {
  const parts: ReactNode[] = [];
  let plain = true, last = 0;
  for (const m of text.matchAll(/\{(\d+)\}/g)) {
    if (m.index > last) parts.push(text.slice(last, m.index));
    last = m.index + m[0].length;
    const v = args[Number(m[1])] as ReactNode;
    if (v === null || v === undefined || typeof v === 'boolean') continue;
    if (typeof v === 'object') { plain = false; parts.push(isolate && isValidElement(v) ? createElement('bdi', null, v) : v); } else parts.push(isolate && typeof v === 'string' && v ? '⁨' + v + '⁩' : String(v));
  }
  if (last < text.length) parts.push(text.slice(last));
  return plain ? parts.join('') : createElement(Fragment, null, ...parts);
}

type Plain = string | number;
export function tr(text: TemplateStringsArray, ...args: Plain[]): string;
export function tr(text: TemplateStringsArray, ...args: ReactNode[]): ReactNode;
export function tr(text: TemplateStringsArray, ...args: ReactNode[]): ReactNode {
  const key = text.reduce((a, s, i) => a + '{' + (i - 1) + '}' + s);
  return put(messages[key] || key, args);
}

const rules = new Intl.PluralRules(locale), numbers = new Intl.NumberFormat(locale);
/** The form of an ICU plural for n: "{n, plural, one {# day} other {# days}}". */
export function choose(text: string, n: number, which: Intl.PluralRules = rules): string {
  const forms: Record<string, string> = {};
  for (const m of text.matchAll(/(=?\w+) \{((?:[^{}]|\{\d+\})*)\}/g)) forms[m[1]!] = m[2]!;
  return (forms['=' + n] ?? forms[which.select(n)] ?? forms.other ?? text).replaceAll('#', numbers.format(n));
}
/** A text with a number: trn(n, '# day', '# days'). More values are {0}, {1}. */
export function trn(n: number, one: string, other: string, ...args: Plain[]): string;
export function trn(n: number, one: string, other: string, ...args: ReactNode[]): ReactNode;
export function trn(n: number, one: string, other: string, ...args: ReactNode[]): ReactNode {
  const key = `{n, plural, one {${one}} other {${other}}}`;
  return put(choose(messages[key] || key, n), args);
}

/** The languages that this organization offers. */
export const languages = (root?.dataset.languages ?? 'en').split(' ');
/** A language in itself: français. Whoever looks for theirs reads only that. */
export const autonym = (code: string) => { const s = new Intl.DisplayNames([code], { type: 'language' }).of(code) ?? code; return s.charAt(0).toLocaleUpperCase(code) + s.slice(1); };

/** Between the things of a list. */
export const comma = ({ ar: '، ', ja: '、' } as Messages)[lang] ?? ', ';
const or = new Intl.ListFormat(locale, { type: 'disjunction' });
export const either = (l: string[]) => or.format(l);
