import { judge, staticFindings } from './authorize.js';
import { retryChain } from '../evidence/trace.js';
import { check, digest, hex, id, one, shape } from '../lib/format.js';

export const REVISIT_RULES = ['candidate-rule-changed', 'dependency-changed'];

// Fixed promises made when a remediation is opened. Each is independently
// assessed at closure, so one failing item never erases another item's history.
export const PROMISES = [
  'rule-fields-authorized',
  'retry-condition-replayed',
  'retry-attempt-confirmed',
  'mandatory-fields-present',
  'evidence-bound-to-candidate',
];

// Late-bound loader avoids a module cycle with the ledger layer.
let loadPacket = () => { throw new Error('packet loader not registered'); };
export function registerPacketLoader(loader) { loadPacket = loader; }

export function loadEvidence(q, authority, binding, expectedPolicy, notBefore) {
  shape(binding, ['batch', 'exchange'], 'evidence binding');
  const packet = loadPacket(q, authority, hex(binding.batch, 'evidence batch'));
  check(packet.body.policy === expectedPolicy, 'remediation-policy',
    'Remediation evidence must observe the policy being substantiated');
  const exchange = id(binding.exchange, 'evidence exchange');
  const payload = packet.exchanges.get(exchange);
  check(payload, 'remediation-evidence', 'Referenced exchange is absent from the signed packet');
  if (notBefore !== null) {
    check(payload.capturedAt >= notBefore, 'remediation-evidence',
      'A retest must be captured no earlier than the substantiated policy was prepared');
  }
  return { batch: packet.digest, exchange, collector: packet.body.collector, payload };
}

function enabledRule(authority, candidate, routeId) {
  const configured = candidate.rules.get(routeId);
  check(configured?.enabled, 'remediation-policy', 'The substantiated policy does not enable this route');
  return configured;
}

// The digest seals only the immutable facts fixed at opening. Mutable closure
// state lives outside the sealed envelope, so closing a ticket never rewrites
// its identity and historical replays keep matching.
function sealedEnvelope(record) {
  return {
    version: record.version, id: record.id, openedAt: record.openedAt, route: record.route,
    scenario: record.scenario, origin: record.origin, candidatePolicy: record.candidatePolicy,
    candidatePreparedAt: record.candidatePreparedAt, revisitRule: record.revisitRule,
    supersedes: record.supersedes,
  };
}

// Open a remediation against the original release, the scenario that failed and
// the actual outbound decision captured by an authorized collector.
export function openRemediation(q, authority, context, raw, policyLoader, at) {
  const required = ['id', 'review', 'route', 'scenario', 'witness', 'candidatePolicy', 'revisitRule'];
  shape(raw, Object.hasOwn(raw, 'supersedes') ? [...required, 'supersedes'] : required, 'remediation');
  const ticketId = id(raw.id, 'remediation');
  check(!q.get('SELECT id FROM remediations WHERE id=?', ticketId), 'remediation-conflict',
    'Remediation identifier is already in use');
  const routeId = id(raw.route, 'route');
  const route = authority.routes.get(routeId);
  check(route, 'remediation-route', 'Remediation names an unknown route');
  const scenario = id(raw.scenario, 'scenario');
  check(route.scenarios.includes(scenario), 'remediation-scenario',
    'The original failure did not occur under a scenario authorized for this route');
  const candidateDigest = hex(raw.candidatePolicy, 'candidate policy');
  const candidate = policyLoader(q, authority, candidateDigest);
  enabledRule(authority, candidate, routeId);
  const revisitRule = one(raw.revisitRule, REVISIT_RULES, 'revalidation rule');
  const reviewDigest = hex(raw.review, 'originating review');
  const reviewRow = q.get('SELECT candidate FROM reviews WHERE digest=?', reviewDigest);
  check(reviewRow, 'remediation-review', 'The originating review that recorded the failure is missing');
  // The witness is the affected outbound decision under the original (flawed) release
  // generation, so it binds to the review's candidate rather than today's baseline.
  const witness = loadEvidence(q, authority, raw.witness, reviewRow.candidate, null);
  check(witness.payload.route === routeId && witness.payload.scenario === scenario,
    'remediation-evidence', 'Witness does not match the recorded route and scenario');
  const originRule = policyLoader(q, authority, reviewRow.candidate).rules.get(routeId);
  const original = judge(authority, route, originRule, witness.payload);
  check(original.outcome === 'violation', 'remediation-evidence',
    'A remediation needs a signed record of the original failing outbound decision');
  const supersedes = raw.supersedes === undefined ? null : id(raw.supersedes, 'superseded remediation');
  if (supersedes) {
    const prior = q.get('SELECT status, candidate_policy FROM remediations WHERE id=?', supersedes);
    check(prior && prior.status === 'closed' && prior.candidate_policy !== candidateDigest,
      'remediation-lineage', 'A new-generation remediation must follow a closed one under another policy');
  }
  const record = {
    version: 1, id: ticketId, openedAt: at, status: 'open', route: routeId, scenario,
    origin: {
      review: reviewDigest, release: reviewRow.candidate, route: routeId, scenario,
      witness: { batch: witness.batch, exchange: witness.exchange, collector: witness.collector },
      findings: original.findings,
    },
    candidatePolicy: candidateDigest, candidatePreparedAt: context.staged === candidateDigest
      ? context.stage_at : at,
    revisitRule, supersedes, closure: null,
  };
  const recordDigest = digest(sealedEnvelope(record));
  q.run('INSERT INTO remediations (id, digest, candidate_policy, opened_at, record_json) VALUES (?,?,?,?,?)',
    ticketId, recordDigest, candidateDigest, at, JSON.stringify(record));
  return { ...record, digest: recordDigest };
}

// Replay the exact conditions of the original failure and assess every promise.
export function assessClosure(authority, candidate, ticket, retest) {
  const route = authority.routes.get(ticket.route);
  const configured = enabledRule(authority, candidate, ticket.route);
  const verdict = judge(authority, route, configured, retest.payload);
  const chain = retryChain(retest.payload.hops);
  const finalHop = retest.payload.hops.at(-1);
  const checks = {
    'rule-fields-authorized': staticFindings(authority, route, configured).length === 0,
    'retry-condition-replayed': chain !== null &&
      retest.payload.route === ticket.route && retest.payload.scenario === ticket.scenario,
    'retry-attempt-confirmed': chain !== null && finalHop.state === 'transmitted' &&
      finalHop.response.result === 'accepted' && verdict.outcome === 'confirmed',
    'mandatory-fields-present': chain !== null &&
      route.mandatory.every(field => chain.retried.fields.includes(field)),
    // Fresh evidence must be a new packet captured after the substantiated policy
    // was prepared; the original witness packet can never serve as its own retest.
    'evidence-bound-to-candidate': retest.batch !== ticket.origin.witness.batch &&
      retest.payload.capturedAt >= ticket.candidatePreparedAt,
  };
  const promises = PROMISES.map(name => ({
    promise: name, satisfied: checks[name] === true,
    evidence: { batch: retest.batch, exchange: retest.exchange, collector: retest.collector },
  }));
  return { promises, unmet: promises.filter(item => !item.satisfied).map(item => item.promise),
    verdict, retried: chain !== null, chain };
}

// Conditions under which a later release must ask for a fresh validation.
export function revisitConditions(ticket) {
  const trigger = ticket.revisitRule === 'dependency-changed'
    ? 'the retry dependency (peer pin, channel, method or destination) changes again'
    : 'the route rule changes again';
  return [
    `policy ${ticket.candidatePolicy} is no longer the release candidate`,
    trigger,
    'a rollback resets the lineage: open a follow-up remediation instead of reusing this closure',
  ];
}

export function parseTicket(row) {
  const record = JSON.parse(row.record_json);
  check(record.id === row.id && digest(sealedEnvelope(record)) === row.digest,
    'remediation-integrity', 'Stored remediation differs from its sealed opening record');
  return { ...record, digest: row.digest };
}

export function getTicket(q, ticketId) {
  const row = q.get('SELECT * FROM remediations WHERE id=?', id(ticketId, 'remediation'));
  check(row, 'remediation-missing', 'Remediation is not recorded');
  return parseTicket(row);
}
