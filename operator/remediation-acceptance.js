import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { initialize, workspace } from './workspace.js';
import { PRIMARY, SECONDARY, TERTIARY, sample, START } from './example.js';

// End-to-end remediation rehearsal on entirely synthetic, .test-only material.
// Two independent retry failures get two independent remediations:
//   ticket A is first closed with a routine record that never exercised the
//   retry condition (rejected), then with the genuine corresponding retest;
//   ticket B is closed directly with its genuine retest and keeps that history
//   even though A's first application failed.
const assets = sample();
const dir = mkdtempSync(join(tmpdir(), 'case-transfer-remediation-'));
const db = join(dir, 'remediation.db');
let now = START;
const clock = () => now;
const { directory, baseline, item, retryItem, packet, candidate } = assets;

function importExchanges(name, policy, exchanges, station = 0) {
  const issued = Math.max(now, ...exchanges.map(entry =>
    entry.capturedAt + entry.hops.at(-1).elapsedMs + 1));
  return api.import(packet(name, policy, issued, exchanges, station));
}

let api;
try {
  const init = initialize(db, directory, baseline, clock);
  api = workspace(db, clock);

  // --- 1. Original generation: a flawed candidate drives two failing retry decisions.
  now += 40;
  const flawed = candidate('retry-legacy-r1', [TERTIARY, { enabled: true }]);
  const flawedStage = api.stage(flawed);
  now += 10;
  // Each witness: first attempt gets a failure receipt, the retry is accepted but
  // omits a mandatory field — precisely the class of problem under remediation.
  const witnessA = retryItem('witness-a', PRIMARY, 'retry', now - 30, { retryFields: [] });
  const witnessB = retryItem('witness-b', TERTIARY, 'retry', now - 25, { retryFields: [] });
  const originBatch = importExchanges('origin-failures', flawed, [witnessA, witnessB]);
  const originWindow = { from: START, through: now };
  const originReview = api.review(originWindow);
  assert.ok([PRIMARY, TERTIARY].every(route => originReview.report.blockers.includes(route)),
    'both retry routes carrying the flawed decisions must block');
  assert.throws(() =>
    api.approve({ review: originReview.digest, expectedActive: init.active, operator: 'duty-lead' }),
    { code: 'review-blocked' });

  // --- 2. Remediation team prepares the fixed policy intended for release.
  now += 20;
  const fixed = candidate('retry-hardened',
    [PRIMARY, { fields: ['case-token', 'document-type'] }],
    [TERTIARY, { enabled: true, fields: ['case-reference', 'document-type'] }]);
  const staged = api.stage(fixed);
  now += 30;

  // Two qualified routine requests: valid, but they never pass the retry process.
  const routineA = item('routine-a', PRIMARY, 'routine', now - 20);
  const routineB = item('routine-b', TERTIARY, 'routine', now - 18);
  const routineSecondary = item('routine-secondary', SECONDARY, 'routine', now - 17);
  const routinePacket = importExchanges('routine-only', fixed, [routineA, routineB, routineSecondary]);
  // Genuine corresponding retests replaying each failure condition.
  const retestA = retryItem('retest-a', PRIMARY, 'retry', now - 16);
  const retestB = retryItem('retest-b', TERTIARY, 'retry', now - 14);
  const retestBatch = importExchanges('retry-retests', fixed, [retestA, retestB]);

  // --- 3. Open two remediations pointing at release, scenario and real decision.
  const openA = api.openRemediation({
    id: 'remedy-heritage-retry', review: originReview.digest, route: PRIMARY, scenario: 'retry',
    witness: { batch: originBatch.digest, exchange: 'witness-a' },
    candidatePolicy: staged.digest, revisitRule: 'candidate-rule-changed',
  });
  const openB = api.openRemediation({
    id: 'remedy-judicial-retry', review: originReview.digest, route: TERTIARY, scenario: 'retry',
    witness: { batch: originBatch.digest, exchange: 'witness-b' },
    candidatePolicy: staged.digest, revisitRule: 'dependency-changed',
  });
  assert.equal(openA.status, 'open');
  assert.equal(openB.origin.witness.exchange, 'witness-b');

  // --- 4. Ticket A: routine record looks fine but did not replay the condition.
  const rejected = api.requestClosure({
    id: openA.id, attempt: 'routine-application', candidatePolicy: staged.digest, operator: 'duty-lead',
    evidence: { batch: routinePacket.digest, exchange: 'routine-a' },
  });
  assert.equal(rejected.accepted, false);
  assert.ok(rejected.unmet.includes('retry-condition-replayed'));
  assert.ok(rejected.unmet.includes('retry-attempt-confirmed'));
  assert.equal(api.remediation(openA.id).ticket.status, 'open');
  // The rejected application is retained and idempotent under the same identifier.
  const replay = api.requestClosure({
    id: openA.id, attempt: 'routine-application', candidatePolicy: staged.digest, operator: 'duty-lead',
    evidence: { batch: routinePacket.digest, exchange: 'routine-a' },
  });
  assert.equal(replay.duplicate, true);
  assert.equal(replay.accepted, false);

  // Ticket B's independent closure is not affected by A's failed application.
  const closedB = api.requestClosure({
    id: openB.id, attempt: 'genuine-retest', candidatePolicy: staged.digest, operator: 'duty-lead',
    evidence: { batch: retestBatch.digest, exchange: 'retest-b' },
  });
  assert.equal(closedB.accepted, true);
  assert.deepEqual(closedB.promises.map(item => item.satisfied), [true, true, true, true, true]);

  // --- 5. Ticket A is re-applied with the genuine corresponding retest and closes.
  const closedA = api.requestClosure({
    id: openA.id, attempt: 'replay-application', candidatePolicy: staged.digest, operator: 'duty-lead',
    evidence: { batch: retestBatch.digest, exchange: 'retest-a' },
  });
  assert.equal(closedA.accepted, true);

  // Queries show which promises each piece of evidence satisfied and when to revisit.
  const viewA = api.remediation(openA.id);
  const viewB = api.remediation(openB.id);
  assert.equal(viewA.attempts.length, 2);
  assert.equal(viewA.attempts[0].accepted, false);
  assert.equal(viewA.attempts[1].accepted, true);
  assert.equal(viewB.attempts.length, 1);
  assert.ok(viewA.revisitWhen.some(line => line.includes(staged.digest)));
  assert.ok(viewB.revisitWhen.some(line => line.includes('dependency')));

  // --- 6. Release gate: the fixed candidate can only be approved once both close.
  const ready = api.readiness(staged.digest);
  assert.equal(ready.releaseBlocked, false);
  assert.equal(ready.open.length, 0);
  assert.equal(ready.rejectedAttempts, 1);
  const releaseWindow = { from: START, through: now };
  const releaseReview = api.review(releaseWindow);
  const approval = api.approve({ review: releaseReview.digest, expectedActive: init.active, operator: 'duty-lead' });
  assert.equal(approval.active, staged.digest);
  assert.deepEqual(approval.remediationGate.closed.map(item => item.id).sort(),
    [openA.id, openB.id]);

  // --- 7. New generation after a retry dependency change: history stays readable,
  // never an automatic pass. The dependency (HTTP method of the retry transport) is
  // changed within what the authorization allows, so the peer pin itself is untouched.
  now += 25;
  const rollback = candidate('retry-dependency-r2',
    [PRIMARY, { method: 'PUT' }],
    [TERTIARY, { enabled: true, method: 'PUT' }]);
  const nextStage = api.stage(rollback);
  now += 25;
  // Complete, qualified observations under the new dependency so the review itself
  // passes; the remaining blocker must be the open remediation, not missing evidence.
  const methodFor = routeId => rollback.rules.find(rule => rule.route === routeId).method;
  const r2Exchanges = [
    item('r2-primary-routine', PRIMARY, 'routine', now - 22, { method: methodFor(PRIMARY) }),
    item('r2-tertiary-routine', TERTIARY, 'routine', now - 21, { method: methodFor(TERTIARY) }),
    item('r2-secondary-routine', SECONDARY, 'routine', now - 20),
    retryItem('r2-primary-retry-cover', PRIMARY, 'retry', now - 19),
    retryItem('r2-tertiary-retry', TERTIARY, 'retry', now - 18),
  ];
  // Align the synthetic method inside the retry helper output with the new dependency.
  for (const entry of [r2Exchanges[3], r2Exchanges[4]]) {
    for (const hop of entry.hops) hop.method = methodFor(entry.route);
  }
  importExchanges('r2-coverage', rollback, r2Exchanges);
  // Old closed tickets are still fully queryable...
  const historicalA = api.remediation(openA.id);
  assert.equal(historicalA.ticket.status, 'closed');
  assert.equal(historicalA.ticket.candidatePolicy, staged.digest);
  // ...but they do not belong to the new candidate, which starts blocked.
  const nextReadiness = api.readiness(nextStage.digest);
  assert.equal(nextReadiness.total, 0);
  assert.equal(nextReadiness.releaseBlocked, false); // no tickets yet: gate alone cannot invent them
  const followUp = api.openRemediation({
    id: 'remedy-heritage-r2', review: originReview.digest, route: PRIMARY, scenario: 'retry',
    witness: { batch: originBatch.digest, exchange: 'witness-a' },
    candidatePolicy: nextStage.digest, revisitRule: 'dependency-changed', supersedes: openA.id,
  });
  assert.equal(followUp.supersedes, openA.id);
  assert.equal(api.readiness(nextStage.digest).releaseBlocked, true);
  const openGateReview = api.review({ from: START, through: now });
  assert.deepEqual(openGateReview.report.blockers, []);
  assert.throws(() =>
    api.approve({ review: openGateReview.digest, expectedActive: staged.digest, operator: 'duty-lead' }),
    { code: 'remediation-open' });

  // Fresh retest under the new dependency closes the new-generation remediation.
  const nextRetest = retryItem('retest-a-r2', PRIMARY, 'retry', now - 12, { failure: 'timeout' });
  for (const hop of nextRetest.hops) hop.method = methodFor(PRIMARY);
  const nextBatch = importExchanges('r2-retests', rollback, [nextRetest]);
  const closedR2 = api.requestClosure({
    id: followUp.id, attempt: 'r2-retest', candidatePolicy: nextStage.digest, operator: 'duty-lead',
    evidence: { batch: nextBatch.digest, exchange: 'retest-a-r2' },
  });
  assert.equal(closedR2.accepted, true);
  const finalReview = api.review({ from: START, through: now });
  api.approve({ review: finalReview.digest, expectedActive: staged.digest, operator: 'duty-lead' });

  const journal = api.verifyJournal();
  const summary = {
    remediations: journal.remediations, closures: journal.closures, rejectedApplications: journal.rejections,
    releases: journal.releases,
    ticketA: { id: openA.id, status: viewA.ticket.status, attempts: viewA.attempts.map(a =>
      ({ attempt: a.attempt, accepted: a.accepted, unmet: a.unmet })), revisitWhen: viewA.revisitWhen },
    ticketB: { id: openB.id, status: viewB.ticket.status, evidence: closedB.promises[0].evidence,
      revisitWhen: viewB.revisitWhen },
    lineage: { followUp: followUp.id, supersedes: followUp.supersedes,
      oldClosureStillReadable: historicalA.ticket.closure.attempt },
    firstRelease: approval.remediationGate,
  };
  process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
} finally {
  api?.close();
  rmSync(dir, { recursive: true, force: true });
}
