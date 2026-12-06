import { assessClosure, getTicket, loadEvidence, openRemediation as openGate,
  revisitConditions } from '../gate/remediation.js';
import { check, id, shape, stable } from '../lib/format.js';
import { loadPolicy } from './control.js';
import { event } from './timeline.js';

export function openRemediation(q, authority, context, raw, at) {
  const ticket = openGate(q, authority, context, raw, loadPolicy, at);
  event(q, at, 'remediation-opened', ticket.id, {
    candidate: ticket.candidatePolicy, route: ticket.route, scenario: ticket.scenario,
    review: ticket.origin.review, witness: ticket.origin.witness, supersedes: ticket.supersedes,
  });
  return ticket;
}

function preparedCandidate(context, candidateDigest) {
  const anchored = context.staged ?? context.active;
  check(candidateDigest === anchored, 'remediation-policy',
    'Closure must substantiate the policy currently staged for release (or the active release)');
  return anchored;
}

// Every closure application is retained. A rejection stays on file and leaves the
// ticket open, so other tickets and later evidence keep their independent history.
export function requestClosure(q, authority, context, raw, at) {
  shape(raw, ['id', 'attempt', 'evidence', 'candidatePolicy', 'operator'], 'closure request');
  const ticketId = id(raw.id, 'remediation');
  const attempt = id(raw.attempt, 'closure attempt');
  const operator = id(raw.operator, 'operator');
  const ticket = getTicket(q, ticketId);
  const prior = q.get('SELECT * FROM remediation_attempts WHERE remediation=? AND attempt=?', ticketId, attempt);
  if (prior) {
    const saved = JSON.parse(prior.record_json);
    check(saved.evidence.batch === raw.evidence.batch && saved.evidence.exchange === raw.evidence.exchange &&
      saved.operator === operator && saved.candidatePolicy === raw.candidatePolicy,
      'remediation-attempt-conflict', 'This attempt identifier already carries different facts');
    return { id: ticketId, attempt, accepted: prior.accepted === 1, duplicate: true,
      unmet: saved.unmet, promises: saved.promises };
  }
  check(ticket.status === 'open', 'remediation-closed', 'The remediation is already closed; open a follow-up for a new policy');
  const anchored = preparedCandidate(context, raw.candidatePolicy);
  check(anchored === ticket.candidatePolicy, 'remediation-policy',
    'The prepared release policy differs from the policy this remediation substantiates');
  const retest = loadEvidence(q, authority, raw.evidence, anchored, null);
  const candidate = loadPolicy(q, authority, anchored);
  const assessment = assessClosure(authority, candidate, ticket, retest);
  if (retest.payload.route !== ticket.route || retest.payload.scenario !== ticket.scenario) {
    const target = assessment.promises.find(item => item.promise === 'retry-condition-replayed');
    target.satisfied = false;
    assessment.unmet = assessment.promises.filter(item => !item.satisfied).map(item => item.promise);
    assessment.retried = false;
  }
  const evidence = { batch: retest.batch, exchange: retest.exchange, collector: retest.collector };
  const record = {
    attempt, decided: at, operator, evidence, candidatePolicy: anchored,
    accepted: assessment.unmet.length === 0, unmet: assessment.unmet, promises: assessment.promises,
  };
  q.run('INSERT INTO remediation_attempts VALUES (?,?,?,?,?)', ticketId, attempt, at,
    record.accepted ? 1 : 0, stable(record));
  if (!record.accepted) {
    event(q, at, 'remediation-closure-rejected', ticketId, { attempt, unmet: assessment.unmet, evidence });
    return { id: ticketId, attempt, accepted: false, duplicate: false,
      unmet: assessment.unmet, promises: assessment.promises, revisit: revisitConditions(ticket) };
  }
  ticket.status = 'closed';
  ticket.closure = { attempt, decided: at, operator, evidence, promises: assessment.promises };
  const { digest: unused, ...stored } = ticket;
  void unused;
  q.run('UPDATE remediations SET status=?, record_json=? WHERE id=?',
    'closed', stable(stored), ticketId);
  event(q, at, 'remediation-closed', ticketId, { attempt, candidate: anchored, evidence });
  return { id: ticketId, attempt, accepted: true, duplicate: false,
    unmet: [], promises: assessment.promises, digest: ticket.digest };
}

// Tickets are bound to one policy generation. Closed history remains readable but
// never acts as evidence for a different rollback or dependency change.
export function readiness(q, candidateDigest) {
  const rows = q.all('SELECT * FROM remediations WHERE candidate_policy=? ORDER BY id', candidateDigest);
  const tickets = rows.map(row => getTicket(q, row.id));
  const open = tickets.filter(ticket => ticket.status === 'open').map(ticket => ticket.id);
  const closed = tickets.filter(ticket => ticket.status === 'closed').map(ticket => ({
    id: ticket.id, route: ticket.route, scenario: ticket.scenario,
    closedAt: ticket.closure.decided, attempt: ticket.closure.attempt,
    supersedes: ticket.supersedes,
  }));
  const rejectedRow = q.get(`SELECT count(*) AS count FROM remediation_attempts AS a
    JOIN remediations AS r ON r.id = a.remediation
    WHERE r.candidate_policy = ? AND a.accepted = 0`, candidateDigest);
  return {
    candidate: candidateDigest, total: tickets.length, open, closed,
    rejectedAttempts: rejectedRow.count,
    releaseBlocked: open.length > 0,
    revalidationRequired: tickets.filter(ticket => ticket.supersedes !== null).map(ticket => ticket.id),
  };
}

export function enforceReleaseGate(q, candidateDigest) {
  const summary = readiness(q, candidateDigest);
  check(!summary.releaseBlocked, 'remediation-open',
    `Open remediations block this release: ${summary.open.join(', ')}`);
  return summary;
}

export function describeRemediation(q, ticketId) {
  const ticket = getTicket(q, ticketId);
  const attempts = q.all('SELECT * FROM remediation_attempts WHERE remediation=? ORDER BY rowid', ticketId)
    .map(row => JSON.parse(row.record_json));
  return { ticket, attempts, revisitWhen: revisitConditions(ticket),
    readiness: readiness(q, ticket.candidatePolicy) };
}

export function listRemediations(q, candidateDigest = null) {
  const rows = candidateDigest
    ? q.all('SELECT id FROM remediations WHERE candidate_policy=? ORDER BY id', candidateDigest)
    : q.all('SELECT id FROM remediations ORDER BY id');
  return rows.map(row => {
    const ticket = getTicket(q, row.id);
    return { id: ticket.id, status: ticket.status, route: ticket.route, scenario: ticket.scenario,
      candidate: ticket.candidatePolicy, supersedes: ticket.supersedes,
      originReview: ticket.origin.review, witness: ticket.origin.witness };
  });
}
