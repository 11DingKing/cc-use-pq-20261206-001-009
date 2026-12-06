import { destination, METHODS, sameDestination, tlsVersion } from '../lib/endpoint.js';
import { bounded, boolean, check, hex, id, names, number, one, required, shape } from '../lib/format.js';

const STATES = ['transmitted', 'handshake-refused', 'policy-blocked'];
const RESPONSES = ['accepted', 'redirect', 'rejected', 'timeout'];

function channel(raw) {
  if (raw === null) return null;
  shape(raw, ['version', 'pin', 'peerVerified', 'clientVerified'], 'observed TLS');
  return {
    version: tlsVersion(raw.version), pin: hex(raw.pin, 'observed certificate fingerprint'),
    peerVerified: boolean(raw.peerVerified, 'verified peer'),
    clientVerified: boolean(raw.clientVerified, 'verified client'),
  };
}

function response(raw) {
  if (raw === null) return null;
  shape(raw, ['result', 'next'], 'observed response');
  const result = one(raw.result, RESPONSES, 'response result');
  check((result === 'redirect') === (raw.next !== null), 'redirect-target', 'Only redirects have a next destination');
  return { result, next: raw.next === null ? null : destination(raw.next) };
}

function hop(raw) {
  shape(raw, ['target', 'method', 'elapsedMs', 'state', 'tls', 'fields', 'response'], 'observed hop');
  const record = {
    target: destination(raw.target), method: one(raw.method, METHODS, 'observed method'),
    elapsedMs: number(raw.elapsedMs, 0, 300_000, 'hop elapsed milliseconds'),
    state: one(raw.state, STATES, 'hop state'), tls: channel(raw.tls),
    fields: names(raw.fields, 96, 'observed field names'), response: response(raw.response),
  };
  if (record.state === 'transmitted') {
    check(record.tls && record.response, 'hop-state', 'A transmitted request needs TLS and a response outcome');
  } else {
    check(record.fields.length === 0 && record.response === null, 'hop-state', 'Unsent requests cannot disclose fields or have responses');
    check(record.state === 'handshake-refused' || record.tls === null, 'hop-state', 'Blocked requests must precede handshake');
  }
  return record;
}

// A retry follows a terminal failure receipt (rejection/timeout) and re-attempts
// the same destination. A redirect instead follows the peer-provided next target.
export function isRetryContinuation(preceding, current) {
  return ['rejected', 'timeout'].includes(preceding.response?.result) &&
    sameDestination(preceding.target, current.target);
}

export function trace(raw) {
  const hops = required(bounded(raw, 8, 'exchange trace'), 'exchange trace').map(hop);
  for (let index = 1; index < hops.length; index++) {
    const preceding = hops[index - 1];
    const current = hops[index];
    const redirected = preceding.response?.result === 'redirect' &&
      sameDestination(preceding.response.next, current.target);
    check(redirected || isRetryContinuation(preceding, current),
      'trace-continuity', 'Followed request is not a redirect target or a same-destination retry');
    check(preceding.elapsedMs <= current.elapsedMs, 'trace-time', 'Hop times must be nondecreasing');
  }
  return hops;
}

// A genuine retry exercise has a failure receipt followed by a fresh attempt at
// the same destination. Routine single-hop requests never qualify.
export function retryChain(hops) {
  const retryHop = hops.findIndex((hop, index) =>
    index > 0 && isRetryContinuation(hops[index - 1], hop));
  if (retryHop < 0) return null;
  return { retryHop, failedHop: retryHop - 1,
    retried: hops[retryHop], failureReceipt: hops[retryHop - 1].response.result };
}

export function hasTransmission(hops) {
  return hops.some(hop => hop.state === 'transmitted');
}

export function terminalState(hops) {
  const last = hops.at(-1);
  return last.state === 'transmitted' ? last.response.result : last.state;
}

export function traceScope(record) {
  return { route: record.route, scenario: record.scenario, capturedAt: record.capturedAt,
    states: record.hops.map(item => item.state), terminal: terminalState(record.hops) };
}
