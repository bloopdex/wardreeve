// Columns of parts by day, and a chain of relationships.
import { useState, type ReactNode } from 'react';
import { ceiling } from './pure.ts';
import { Empty, More, Table, number } from './ui';
import { locale, tr } from './i18n.ts';

type Series<T> = { name: string; color: 'a' | 'b' | 'c'; of: (r: T) => number };
const day = new Intl.DateTimeFormat(locale, { day: 'numeric', month: 'short', timeZone: 'UTC' });

/** Counts by day, stacked. Every number is also in the table below. */
export function Days<T extends { day: string }>({ rows, series, name, none }: { rows: T[]; series: Series<T>[]; name: string; none: ReactNode }) {
  const [at, set] = useState<number | null>(null);
  const total = (r: T) => series.reduce((a, s) => a + s.of(r), 0);
  if (!rows.some(r => total(r) > 0)) return <Empty>{none}</Empty>;
  const top = ceiling(Math.max(...rows.map(total))), label = (r: T) => day.format(new Date(r.day)), now = at === null ? null : rows[at];
  return <figure className="chart" onMouseLeave={() => set(null)}>
    <div className="legend">{series.map(s => <span key={s.name}><i className={'c-' + s.color} />{s.name}{now && <> <strong>{number.format(s.of(now))}</strong></>}</span>)}<span className="on">{now ? label(now) : ''}</span></div>
    <div className="plot">
      <div className="grid" aria-hidden="true">{[1, .5, 0].map(x => <span key={x} style={{ bottom: x * 100 + '%' }}><em>{number.format(top * x)}</em></span>)}</div>
      <div className="columns" role="img" aria-label={name + ': ' + rows.map(r => label(r) + ' ' + series.map(s => s.name + ' ' + s.of(r)).join(', ')).join('; ')}>
        {rows.map((r, i) => <div key={r.day} className={at === i ? 'column now' : 'column'} onMouseEnter={() => set(i)}>{series.map(s => s.of(r) > 0 && <b key={s.name} className={'c-' + s.color} style={{ height: s.of(r) / top * 100 + '%' }} />)}</div>)}
      </div>
      <div className="axis" aria-hidden="true"><span>{label(rows[0]!)}</span><span>{label(rows.at(-1)!)}</span></div>
    </div>
    <More label={tr`As a table`}><Table name={name} rows={rows} cols={[[tr`Day`, r => label(r)], ...series.map(s => [s.name, (r: T) => number.format(s.of(r))] as [string, (r: T) => ReactNode])]} /></More>
  </figure>;
}
