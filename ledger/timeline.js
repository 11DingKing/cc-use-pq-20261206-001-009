import { check, digest, hex, number, parse, stable } from '../lib/format.js';

const GENESIS = '0'.repeat(64);
const MAX_ITEMS = 128;

function checksum(row) {
  return digest(['case-transfer.journal.v1', row.sequence, row.happened, row.event, row.reference, row.extra, row.previous]);
}

export function event(q, at, eventName, reference, extra) {
  const tail = q.get('SELECT sequence,digest FROM journal ORDER BY sequence DESC LIMIT 1');
  const row = { sequence: (tail?.sequence ?? 0) + 1, happened: at, event: eventName, reference,
    extra: stable(extra), previous: tail?.digest ?? GENESIS };
  q.run('INSERT INTO journal VALUES (?,?,?,?,?,?,?)', row.sequence, at, eventName, reference, row.extra, row.previous, checksum(row));
}

function pageRows(q, after, limit) {
  return q.all('SELECT * FROM journal WHERE sequence>? ORDER BY sequence LIMIT ?', after, limit);
}

export function timeline(q, after, limit) {
  number(after, 0, Number.MAX_SAFE_INTEGER, 'timeline cursor');
  number(limit, 1, MAX_ITEMS, 'event page size');
  const rows = pageRows(q, after, limit + 1);
  const hasMore = rows.length > limit;
  if (hasMore) rows.pop();
  return { events: rows.map(row => ({ ...row, extra: parse(row.extra, 'event metadata') })),
    next: rows.at(-1)?.sequence ?? after, hasMore };
}

export function verifyTimeline(q, anchor) {
  if (anchor !== null) hex(anchor, 'independent journal head');
  let sequence = 0;
  let previous = GENESIS;
  let happened = 0;
  for (let rows = pageRows(q, sequence, MAX_ITEMS); rows.length; rows = pageRows(q, sequence, MAX_ITEMS)) {
    for (const row of rows) {
      check(row.sequence === sequence + 1 && row.happened >= happened && row.previous === previous && row.digest === checksum(row),
        'journal-integrity', 'Journal is inconsistent');
      sequence = row.sequence;
      previous = row.digest;
      happened = row.happened;
    }
  }
  check(anchor === null || anchor === previous, 'journal-head', 'Journal head differs from the independent record');
  return { events: sequence, head: previous };
}
