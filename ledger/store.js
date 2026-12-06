import { closeSync, openSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { check, time } from '../lib/format.js';

const APP = 0x45475231;
const SCHEMA = 2;
const schema = `
CREATE TABLE policies (
  id TEXT PRIMARY KEY,
  digest TEXT NOT NULL UNIQUE,
  document TEXT NOT NULL
) STRICT;
CREATE TABLE workspace (
  id INTEGER PRIMARY KEY CHECK (id=1),
  registry TEXT NOT NULL,
  matter TEXT NOT NULL,
  active TEXT NOT NULL REFERENCES policies(digest),
  staged TEXT REFERENCES policies(digest),
  stage_at INTEGER,
  clock INTEGER NOT NULL,
  CHECK ((staged IS NULL) = (stage_at IS NULL))
) STRICT;
CREATE TABLE batches (
  digest TEXT PRIMARY KEY,
  collector TEXT NOT NULL,
  name TEXT NOT NULL,
  policy TEXT NOT NULL REFERENCES policies(digest),
  issued INTEGER NOT NULL,
  arrived INTEGER NOT NULL,
  first_capture INTEGER NOT NULL,
  last_capture INTEGER NOT NULL CHECK (last_capture >= first_capture),
  document TEXT NOT NULL,
  UNIQUE (collector, name)
) STRICT;
CREATE INDEX batch_window ON batches(policy, first_capture, last_capture);
CREATE TABLE exchanges (
  collector TEXT NOT NULL,
  identifier TEXT NOT NULL,
  batch TEXT NOT NULL REFERENCES batches(digest),
  policy TEXT NOT NULL REFERENCES policies(digest),
  captured INTEGER NOT NULL,
  route TEXT NOT NULL,
  scenario TEXT NOT NULL,
  PRIMARY KEY (collector, identifier)
) STRICT;
CREATE INDEX exchanges_window ON exchanges(policy, captured, route, scenario);
CREATE INDEX exchange_batch ON exchanges(batch);
CREATE TABLE reviews (
  digest TEXT PRIMARY KEY,
  active TEXT NOT NULL REFERENCES policies(digest),
  candidate TEXT NOT NULL REFERENCES policies(digest),
  captured_from INTEGER NOT NULL,
  captured_until INTEGER NOT NULL,
  stage_at INTEGER NOT NULL,
  reviewed_at INTEGER NOT NULL,
  report TEXT NOT NULL,
  references_json TEXT NOT NULL
) STRICT;
CREATE TABLE releases (
  number INTEGER PRIMARY KEY,
  review TEXT NOT NULL UNIQUE REFERENCES reviews(digest),
  before TEXT NOT NULL REFERENCES policies(digest),
  after TEXT NOT NULL UNIQUE REFERENCES policies(digest),
  operator TEXT NOT NULL,
  approved INTEGER NOT NULL
) STRICT;
CREATE TABLE journal (
  sequence INTEGER PRIMARY KEY,
  happened INTEGER NOT NULL,
  event TEXT NOT NULL,
  reference TEXT NOT NULL,
  extra TEXT NOT NULL,
  previous TEXT NOT NULL,
  digest TEXT NOT NULL UNIQUE
) STRICT;
CREATE TABLE remediations (
  id TEXT PRIMARY KEY,
  digest TEXT NOT NULL UNIQUE,
  candidate_policy TEXT NOT NULL REFERENCES policies(digest),
  opened_at INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed')),
  record_json TEXT NOT NULL
) STRICT;
CREATE INDEX remediation_candidates ON remediations(candidate_policy, status);
CREATE TABLE remediation_attempts (
  remediation TEXT NOT NULL REFERENCES remediations(id),
  attempt TEXT NOT NULL,
  decided INTEGER NOT NULL,
  accepted INTEGER NOT NULL,
  record_json TEXT NOT NULL,
  PRIMARY KEY (remediation, attempt)
) STRICT;
`;

function connection(file) {
  const db = new DatabaseSync(file, { enableForeignKeyConstraints: true, enableDoubleQuotedStringLiterals: false });
  try {
    db.exec('PRAGMA busy_timeout=3000; PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL');
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

function adapter(db) {
  const statements = new Map();
  function statement(sql) {
    if (!statements.has(sql)) statements.set(sql, db.prepare(sql));
    return statements.get(sql);
  }
  const q = {
    get: (sql, ...args) => statement(sql).get(...args),
    all: (sql, ...args) => statement(sql).all(...args),
    run: (sql, ...args) => statement(sql).run(...args),
  };
  function transaction(begin, callback) {
    db.exec(begin);
    try {
      const answer = callback(q);
      db.exec('COMMIT');
      return answer;
    } catch (error) {
      if (db.isTransaction) db.exec('ROLLBACK');
      throw error;
    }
  }
  return {
    read: callback => transaction('BEGIN', callback),
    write(at, callback) {
      time(at, 'operation time');
      return transaction('BEGIN IMMEDIATE', handle => {
        const context = state(handle);
        check(at >= context.clock, 'clock-regression', 'Operating clock is earlier than the last transaction');
        const result = callback(handle, context);
        handle.run('UPDATE workspace SET clock=? WHERE id=1', at);
        return result;
      });
    },
    schema: callback => transaction('BEGIN IMMEDIATE', callback),
    close: () => db.close(),
  };
}

export function newStore(file, seed) {
  const fd = openSync(file, 'wx', 0o600);
  closeSync(fd);
  const db = connection(file);
  const work = adapter(db);
  try {
    db.exec('PRAGMA journal_mode=WAL');
    work.schema(q => {
      db.exec(`PRAGMA application_id=${APP}; PRAGMA user_version=${SCHEMA}; ${schema}`);
      seed(q);
    });
  } finally {
    work.close();
  }
}

export function openStore(file) {
  const fd = openSync(file, 'r+');
  closeSync(fd);
  const db = connection(file);
  try {
    check(db.prepare('PRAGMA application_id').get().application_id === APP &&
      db.prepare('PRAGMA user_version').get().user_version === SCHEMA,
    'database', 'This is not a supported workspace database');
    return adapter(db);
  } catch (error) {
    db.close();
    throw error;
  }
}

export function state(q) {
  const row = q.get('SELECT * FROM workspace WHERE id=1');
  check(row, 'uninitialized', 'The workspace is not initialized');
  return row;
}
