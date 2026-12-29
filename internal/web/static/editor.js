// A small text editor: a real text area, so that every browser and screen reader knows it, over a
// colored copy of its text.
import { h } from './core.js';

const words = {
  cedar: /(\/\/.*)|("(?:[^"\\\n]|\\.)*"?)|(@\w+)|\b(permit|forbid|when|unless|principal|action|resource|context|in|is|has|like|if|then|else|true|false)\b/g,
  json: /(\/\/.*)|("(?:[^"\\\n]|\\.)*"(?=\s*:))|("(?:[^"\\\n]|\\.)*"?)|\b(true|false|null)\b/g,
};
const colors = { cedar: ['hl-c', 'hl-s', 'hl-a', 'hl-k'], json: ['hl-c', 'hl-k', 'hl-s', 'hl-a'] };

function paint(line, language) {
  const out = [];
  let last = 0;
  for (const m of line.matchAll(words[language])) {
    out.push(line.slice(last, m.index), h('span', { class: colors[language][m.slice(1).findIndex(x => x !== undefined)] }, m[0]));
    last = m.index + m[0].length;
  }
  out.push(line.slice(last));
  return out;
}

/** Makes an editor with text, el, mark(lines), fit() and onchange. */
export function editor({ label, text, language, readonly }) {
  const copy = h('pre', { 'aria-hidden': 'true' }), area = h('textarea', { 'aria-label': label, spellcheck: 'false', autocapitalize: 'none', autocomplete: 'off', readonly, wrap: 'soft' });
  let bad = new Set();
  const draw = () => copy.replaceChildren(...area.value.split('\n').map((l, i) => h('span', { class: bad.has(i + 1) ? 'ln bad' : 'ln', 'data-n': i + 1 }, paint(l, language), '\n')));
  area.value = text;
  const me = {
    el: h('div', { class: 'editor' }, copy, area), onchange: null, fit: draw,
    get text() { return area.value; },
    mark(lines) { bad = new Set(lines); draw(); },
  };
  area.addEventListener('input', () => { draw(); me.onchange?.(); });
  // Tab leaves the field, as everywhere; Enter keeps the indentation.
  area.addEventListener('keydown', ev => {
    if (ev.key !== 'Enter' || ev.isComposing || readonly) return;
    const before = area.value.slice(0, area.selectionStart), indent = /[ \t]*/.exec(before.slice(before.lastIndexOf('\n') + 1))[0];
    if (!indent) return;
    ev.preventDefault();
    area.setRangeText('\n' + indent, area.selectionStart, area.selectionEnd, 'end');
    draw();
    me.onchange?.();
  });
  draw();
  return me;
}
