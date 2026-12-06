import { MAX_OBSERVATIONS } from '../gate/review.js';
import { verifyArrival, verifyBatch } from '../evidence/signed.js';
import { check, compare, hex, parse, stable } from '../lib/format.js';
import { event } from './timeline.js';

function span(exchanges) {
  const times = exchanges.map(entry => entry.capturedAt);
  return { first: Math.min(...times), last: Math.max(...times) };
}

function consistentIndex(item, row, batch) {
  return item && batch.body.policy === row.policy && batch.body.collector === row.collector &&
    item.route === row.route && item.scenario === row.scenario && item.capturedAt === row.captured;
}

export function admit(q, authorized, raw, at) {
  const verified = verifyBatch(raw, authorized);
  verifyArrival(verified, at);
  const { body, digest } = verified;
  const policy = q.get('SELECT digest FROM policies WHERE digest=?', body.policy);
  check(policy, 'observation-policy', 'The observed policy is not recorded');
  const old = q.get('SELECT digest FROM batches WHERE collector=? AND name=?', body.collector, body.id);
  if (old) {
    check(old.digest === digest, 'batch-conflict', 'Batch identifier already refers to a different signed packet');
    loadBatch(q, authorized, old.digest);
    return { digest, duplicate: true, exchanges: body.exchanges.length };
  }
  const coverage = span(body.exchanges);
  q.run('INSERT INTO batches VALUES (?,?,?,?,?,?,?,?,?)', digest, body.collector, body.id, body.policy, body.issuedAt,
    at, coverage.first, coverage.last, stable(verified.packet));
  for (const item of body.exchanges) {
    const conflict = q.get('SELECT batch FROM exchanges WHERE collector=? AND identifier=?', body.collector, item.id);
    check(!conflict, 'exchange-conflict', 'Collector has already attached this exchange to another batch');
    q.run('INSERT INTO exchanges VALUES (?,?,?,?,?,?,?)', body.collector, item.id, digest, body.policy,
      item.capturedAt, item.route, item.scenario);
  }
  event(q, at, 'admitted', digest, { collector: body.collector, policy: body.policy, exchanges: body.exchanges.length });
  return { digest, duplicate: false, exchanges: body.exchanges.length };
}

export function loadBatch(q, authorized, reference) {
  const row = q.get('SELECT * FROM batches WHERE digest=?', hex(reference, 'batch digest'));
  check(row, 'batch-missing', 'Recorded signed batch is absent');
  const checked = verifyBatch(parse(row.document, 'stored batch'), authorized);
  const { body } = checked;
  check(checked.digest === row.digest && body.collector === row.collector && body.id === row.name &&
    body.policy === row.policy && body.issuedAt === row.issued && body.issuedAt <= row.arrived,
    'batch-integrity', 'Stored observation does not match its registered context');
  const coverage = span(body.exchanges);
  check(row.first_capture === coverage.first && row.last_capture === coverage.last,
    'batch-index', 'Stored capture range differs from the signed batch');
  const indexes = q.all('SELECT * FROM exchanges WHERE batch=?', row.digest);
  const exchanges = new Map(body.exchanges.map(item => [item.id, item]));
  check(indexes.length === body.exchanges.length && indexes.every(index => consistentIndex(exchanges.get(index.identifier), index, checked)),
    'batch-index', 'Stored observation index does not match the signed batch');
  return { ...checked, arrived: row.arrived, exchanges };
}

export function select(q, authorization, policy, window, stage = null) {
  const from = Math.max(window.from, stage ?? 0);
  const candidates = q.all(`SELECT digest FROM batches WHERE policy=? AND last_capture>=? AND first_capture<?
    LIMIT ?`, policy, from, window.through, MAX_OBSERVATIONS + 1);
  check(candidates.length <= MAX_OBSERVATIONS, 'review-volume', 'Choose a narrower review window');
  const batches = new Map(candidates.map(({ digest }) => [digest, loadBatch(q, authorization, digest)]));
  const rows = q.all(`SELECT * FROM exchanges WHERE policy=? AND captured>=? AND captured<?
    ORDER BY captured, collector, identifier LIMIT ?`, policy, from, window.through,
  MAX_OBSERVATIONS + 1);
  check(rows.length <= MAX_OBSERVATIONS, 'review-volume', 'Choose a narrower review window');
  return rows.map(row => {
    const batch = batches.get(row.batch);
    const item = batch?.exchanges.get(row.identifier);
    check(item && consistentIndex(item, row, batch),
    'batch-index', 'Indexed exchange does not match signed observation');
    return { batch: row.batch, collector: row.collector, payload: item };
  });
}

export function freezeInputs(observations) {
  return Object.fromEntries(Object.entries(observations).map(([side, records]) =>
    [side, records.map(record => [record.batch, record.payload.id])]));
}

export function retake(q, authorization, bindings, policy, window, stage, cache = new Map()) {
  const found = bindings.map(([batchDigest, identifier]) => {
    if (!cache.has(batchDigest)) cache.set(batchDigest, loadBatch(q, authorization, batchDigest));
    const batch = cache.get(batchDigest);
    const item = batch.exchanges.get(identifier);
    check(item && batch.body.policy === policy && item.capturedAt >= Math.max(window.from, stage ?? 0) &&
      item.capturedAt < window.through, 'historical-evidence', 'Selected evidence falls outside the original review');
    return { batch: batchDigest, collector: batch.body.collector, payload: item };
  });
  return found.sort((left, right) => left.payload.capturedAt - right.payload.capturedAt ||
    compare(left.collector, right.collector) || compare(left.payload.id, right.payload.id));
}
