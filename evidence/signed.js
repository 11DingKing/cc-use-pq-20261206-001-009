import { sign, verify } from 'node:crypto';
import { SCENARIOS } from '../lib/register.js';
import { bounded, bytes, check, compare, digest, distinct, hex, id, one, required, shape, stable, time } from '../lib/format.js';
import { trace } from './trace.js';

const DOMAIN = 'case-transfer.offline-observation.v1';
const MAX_AGE = 7 * 24 * 60 * 60 * 1000;

function exchange(raw) {
  shape(raw, ['id', 'route', 'scenario', 'capturedAt', 'hops'], 'observed exchange');
  return {
    id: id(raw.id, 'exchange'), route: id(raw.route, 'observed route'),
    scenario: one(raw.scenario, SCENARIOS, 'scenario'), capturedAt: time(raw.capturedAt, 'capture time'),
    hops: trace(raw.hops),
  };
}

function document(raw) {
  shape(raw, ['version', 'id', 'registry', 'collector', 'policy', 'issuedAt', 'exchanges'], 'observation batch');
  return {
    version: one(raw.version, [1], 'batch version'), id: id(raw.id, 'observation batch'),
    registry: hex(raw.registry, 'trusted registry'), collector: id(raw.collector, 'collector'),
    policy: hex(raw.policy, 'observed policy'), issuedAt: time(raw.issuedAt, 'issue time'),
    exchanges: distinct(required(bounded(raw.exchanges, 64, 'exchanges'), 'exchanges').map(exchange),
      item => item.id, 'exchange identifiers').sort((a, b) => compare(a.id, b.id)),
  };
}

function signedBytes(value) {
  return Buffer.from(stable([DOMAIN, value]));
}

export function signBatch(raw, key) {
  check(key?.type === 'private' && key.asymmetricKeyType === 'ed25519', 'key', 'An Ed25519 signing key is required');
  const body = document(raw);
  return { body, signature: sign(null, signedBytes(body), key).toString('base64url') };
}

export function verifyBatch(raw, authority) {
  shape(raw, ['body', 'signature'], 'signed observations');
  const body = document(raw.body);
  check(body.registry === authority.digest, 'registry-binding', 'Observations name another trusted registry');
  const source = authority.collectors.get(body.collector);
  check(source, 'unknown-collector', 'Collector is not registered');
  const receivedSignature = bytes(raw.signature, 64, 'batch signature');
  check(verify(null, signedBytes(body), source.verification, receivedSignature), 'signature', 'Observation signature is invalid');
  const { from, until, routes } = source.record;
  check(body.issuedAt >= from && body.issuedAt < until, 'collector-time', 'Collector could not sign at the stated time');
  for (const observed of body.exchanges) {
    check(routes.includes(observed.route), 'collector-scope', 'Collector is not allowed to report this route');
    check(observed.capturedAt >= from && observed.capturedAt <= body.issuedAt &&
      observed.hops.at(-1).elapsedMs <= body.issuedAt - observed.capturedAt &&
      body.issuedAt - observed.capturedAt <= MAX_AGE, 'capture-time', 'Exchange falls outside the signed observation window');
  }
  const packet = { body, signature: raw.signature };
  return { packet, body, digest: digest(packet) };
}

export function verifyArrival(batch, now) {
  time(now, 'arrival time');
  check(batch.body.issuedAt <= now, 'future-batch', 'The signed batch has not yet been issued');
}
