import assert from 'node:assert/strict';
import test from 'node:test';
import { PRIMARY, SECONDARY, TERTIARY, work } from './harness.js';

// Build the original flawed generation: a staged candidate whose retry is
// accepted by the peer despite an omitted mandatory field.
function flawedGeneration(scene, route = PRIMARY) {
  const { api, model } = scene;
  const flawed = route === TERTIARY
    ? scene.stage('retry-legacy', [TERTIARY, { enabled: true }])
    : scene.stage('retry-legacy');
  scene.step();
  const witness = model.retryItem('witness', route, 'retry', scene.clock() - 25, { retryFields: [] });
  const origin = api.import(model.packet('origin-flaw', flawed.document, scene.clock(), [witness]));
  const review = api.review(scene.window());
  assert.ok(review.report.blockers.includes(route));
  return { flawed, witness, origin, review };
}

function hardened(scene, route) {
  const staged = scene.stage('retry-hardened',
    route === TERTIARY ? [TERTIARY, { enabled: true, fields: ['case-reference', 'document-type'] }]
      : [PRIMARY, { fields: ['case-token', 'document-type'] }]);
  scene.step();
  return staged;
}

test('a routine record that never replays the retry condition cannot close a remediation', t => {
  const scene = work(t);
  const { api, model } = scene;
  const { review, origin } = flawedGeneration(scene);
  const staged = hardened(scene, PRIMARY);
  const routine = model.item('qualified-routine', PRIMARY, 'routine', scene.clock() - 20);
  const routinePacket = api.import(model.packet('routine-only', staged.document, scene.clock(), [routine]));
  const ticket = api.openRemediation({
    id: 'remedy-a', review: review.digest, route: PRIMARY, scenario: 'retry',
    witness: { batch: origin.digest, exchange: 'witness' },
    candidatePolicy: staged.digest, revisitRule: 'candidate-rule-changed',
  });
  const decision = api.requestClosure({
    id: ticket.id, attempt: 'routine-bid', candidatePolicy: staged.digest, operator: 'lead',
    evidence: { batch: routinePacket.digest, exchange: 'qualified-routine' },
  });
  assert.equal(decision.accepted, false);
  assert.ok(decision.unmet.includes('retry-condition-replayed'));
  assert.ok(decision.unmet.includes('retry-attempt-confirmed'));
  assert.equal(api.remediation(ticket.id).ticket.status, 'open');
  assert.equal(api.readiness(staged.digest).releaseBlocked, true);
  // The rejection is retained and replaying the same bid is idempotent.
  const again = api.requestClosure({
    id: ticket.id, attempt: 'routine-bid', candidatePolicy: staged.digest, operator: 'lead',
    evidence: { batch: routinePacket.digest, exchange: 'qualified-routine' },
  });
  assert.equal(again.duplicate, true);
  assert.equal(again.accepted, false);
});

test('a genuine retest through the failure receipt replays every promise and closes', t => {
  const scene = work(t);
  const { api, model } = scene;
  const { review, origin } = flawedGeneration(scene);
  const staged = hardened(scene, PRIMARY);
  const retest = model.retryItem('real-retest', PRIMARY, 'retry', scene.clock() - 15);
  const packet = api.import(model.packet('retest-run', staged.document, scene.clock(), [retest]));
  const ticket = api.openRemediation({
    id: 'remedy-b', review: review.digest, route: PRIMARY, scenario: 'retry',
    witness: { batch: origin.digest, exchange: 'witness' },
    candidatePolicy: staged.digest, revisitRule: 'candidate-rule-changed',
  });
  const decision = api.requestClosure({
    id: ticket.id, attempt: 'replay-bid', candidatePolicy: staged.digest, operator: 'lead',
    evidence: { batch: packet.digest, exchange: 'real-retest' },
  });
  assert.equal(decision.accepted, true);
  assert.deepEqual(decision.promises.map(item => item.promise), [
    'rule-fields-authorized', 'retry-condition-replayed', 'retry-attempt-confirmed',
    'mandatory-fields-present', 'evidence-bound-to-candidate']);
  assert.ok(decision.promises.every(item => item.satisfied));
  const view = api.remediation(ticket.id);
  assert.equal(view.ticket.status, 'closed');
  assert.equal(view.ticket.origin.release, review.report.candidate);
  assert.ok(view.revisitWhen.some(line => line.includes(staged.digest)));
});

test('an open remediation blocks approval even when the review itself is clean', t => {
  const scene = work(t);
  const { api, model, identity } = scene;
  const { review, origin } = flawedGeneration(scene);
  const staged = hardened(scene, PRIMARY);
  // Full qualified coverage so the review has no ordinary blockers.
  const routine = model.item('cover-routine', PRIMARY, 'routine', scene.clock() - 16);
  const retry = model.retryItem('cover-retry', PRIMARY, 'retry', scene.clock() - 14);
  const secondary = model.item('cover-secondary', SECONDARY, 'routine', scene.clock() - 12);
  api.import(model.packet('coverage', staged.document, scene.clock(), [routine, retry, secondary]));
  api.openRemediation({
    id: 'remedy-gate', review: review.digest, route: PRIMARY, scenario: 'retry',
    witness: { batch: origin.digest, exchange: 'witness' },
    candidatePolicy: staged.digest, revisitRule: 'candidate-rule-changed',
  });
  const clean = api.review(scene.window());
  assert.deepEqual(clean.report.blockers, []);
  assert.throws(() =>
    api.approve({ review: clean.digest, expectedActive: identity.active, operator: 'lead' }),
    { code: 'remediation-open' });
});

test('two independent remediations keep separate histories when one bid fails', t => {
  const scene = work(t);
  const { api, model } = scene;
  // Primary flaw.
  const primaryFlaw = flawedGeneration(scene, PRIMARY);
  const stagedPrimary = scene.stage('retry-hardened-dual',
    [PRIMARY, { fields: ['case-token', 'document-type'] }],
    [TERTIARY, { enabled: true, fields: ['case-reference', 'document-type'] }]);
  scene.step();
  // A second independent flaw on the tertiary route under the same candidate family.
  const tertiaryWitness = model.retryItem('witness-t', TERTIARY, 'retry', scene.clock() - 24, { retryFields: [] });
  const tertiaryOrigin = api.import(model.packet('origin-t', stagedPrimary.document, scene.clock(), [tertiaryWitness]));
  const secondReview = api.review(scene.window());
  const ticketA = api.openRemediation({
    id: 'remedy-independent-a', review: primaryFlaw.review.digest, route: PRIMARY, scenario: 'retry',
    witness: { batch: primaryFlaw.origin.digest, exchange: 'witness' },
    candidatePolicy: stagedPrimary.digest, revisitRule: 'candidate-rule-changed',
  });
  const ticketB = api.openRemediation({
    id: 'remedy-independent-b', review: secondReview.digest, route: TERTIARY, scenario: 'retry',
    witness: { batch: tertiaryOrigin.digest, exchange: 'witness-t' },
    candidatePolicy: stagedPrimary.digest, revisitRule: 'dependency-changed',
  });
  // A fails with a routine record...
  const routine = model.item('a-routine', PRIMARY, 'routine', scene.clock() - 12);
  const routinePacket = api.import(model.packet('a-routine-packet', stagedPrimary.document, scene.clock(), [routine]));
  const failed = api.requestClosure({
    id: ticketA.id, attempt: 'bad', candidatePolicy: stagedPrimary.digest, operator: 'lead',
    evidence: { batch: routinePacket.digest, exchange: 'a-routine' },
  });
  assert.equal(failed.accepted, false);
  // ...while B independently closes with its genuine retest.
  const retestB = model.retryItem('b-retest', TERTIARY, 'retry', scene.clock() - 10);
  for (const hop of retestB.hops) hop.fields = ['case-reference', 'document-type'];
  const packetB = api.import(model.packet('b-packet', stagedPrimary.document, scene.clock(), [retestB]));
  const closedB = api.requestClosure({
    id: ticketB.id, attempt: 'good', candidatePolicy: stagedPrimary.digest, operator: 'lead',
    evidence: { batch: packetB.digest, exchange: 'b-retest' },
  });
  assert.equal(closedB.accepted, true);
  assert.equal(api.remediation(ticketB.id).ticket.status, 'closed');
  assert.equal(api.remediation(ticketA.id).ticket.status, 'open');
  const readiness = api.readiness(stagedPrimary.digest);
  assert.deepEqual(readiness.open, [ticketA.id]);
  assert.equal(readiness.rejectedAttempts, 1);
});

test('a dependency change starts a new generation: closed history is readable but not a pass', t => {
  const scene = work(t);
  const { api, model } = scene;
  const { review, origin } = flawedGeneration(scene);
  const staged = hardened(scene, PRIMARY);
  const retest = model.retryItem('gen-one-retest', PRIMARY, 'retry', scene.clock() - 15);
  const packet = api.import(model.packet('gen-one', staged.document, scene.clock(), [retest]));
  const first = api.openRemediation({
    id: 'remedy-lineage-one', review: review.digest, route: PRIMARY, scenario: 'retry',
    witness: { batch: origin.digest, exchange: 'witness' },
    candidatePolicy: staged.digest, revisitRule: 'dependency-changed',
  });
  api.requestClosure({
    id: first.id, attempt: 'close-one', candidatePolicy: staged.digest, operator: 'lead',
    evidence: { batch: packet.digest, exchange: 'gen-one-retest' },
  });
  assert.equal(api.remediation(first.id).ticket.status, 'closed');

  // New release generation after changing the retry transport dependency.
  scene.step();
  const next = scene.stage('retry-dependency-r2', [PRIMARY, { method: 'PUT' }]);
  scene.step();
  // The old closure does not attach to the new candidate.
  assert.equal(api.readiness(next.digest).total, 0);
  const followUp = api.openRemediation({
    id: 'remedy-lineage-two', review: review.digest, route: PRIMARY, scenario: 'retry',
    witness: { batch: origin.digest, exchange: 'witness' },
    candidatePolicy: next.digest, revisitRule: 'dependency-changed', supersedes: first.id,
  });
  assert.equal(followUp.supersedes, first.id);
  assert.equal(api.readiness(next.digest).releaseBlocked, true);
  // Reusing the old generation's evidence packet is rejected because it is bound
  // to the previous policy, not the one now being substantiated.
  assert.throws(() => api.requestClosure({
    id: followUp.id, attempt: 'stale-bid', candidatePolicy: next.digest, operator: 'lead',
    evidence: { batch: packet.digest, exchange: 'gen-one-retest' },
  }), { code: 'remediation-policy' });
  assert.equal(api.remediation(followUp.id).ticket.status, 'open');
  // A fresh retest under the new dependency closes the new generation.
  const fresh = model.retryItem('gen-two-retest', PRIMARY, 'retry', scene.clock() - 12, { failure: 'timeout' });
  for (const hop of fresh.hops) hop.method = 'PUT';
  const freshPacket = api.import(model.packet('gen-two', next.document, scene.clock(), [fresh]));
  const closed = api.requestClosure({
    id: followUp.id, attempt: 'fresh-bid', candidatePolicy: next.digest, operator: 'lead',
    evidence: { batch: freshPacket.digest, exchange: 'gen-two-retest' },
  });
  assert.equal(closed.accepted, true);
  // Historical closure remains fully readable throughout.
  const history = api.remediation(first.id);
  assert.equal(history.ticket.status, 'closed');
  assert.equal(history.ticket.candidatePolicy, staged.digest);
  assert.equal(api.verifyJournal().closures, 2);
});

test('remediation records survive a restart and the journal still verifies', t => {
  const scene = work(t);
  const { api, model } = scene;
  const { review, origin } = flawedGeneration(scene);
  const staged = hardened(scene, PRIMARY);
  const retest = model.retryItem('persisted-retest', PRIMARY, 'retry', scene.clock() - 15);
  const packet = api.import(model.packet('persisted', staged.document, scene.clock(), [retest]));
  const ticket = api.openRemediation({
    id: 'remedy-persist', review: review.digest, route: PRIMARY, scenario: 'retry',
    witness: { batch: origin.digest, exchange: 'witness' },
    candidatePolicy: staged.digest, revisitRule: 'candidate-rule-changed',
  });
  api.requestClosure({
    id: ticket.id, attempt: 'close', candidatePolicy: staged.digest, operator: 'lead',
    evidence: { batch: packet.digest, exchange: 'persisted-retest' },
  });
  const restarted = scene.restart();
  const view = restarted.remediation(ticket.id);
  assert.equal(view.ticket.status, 'closed');
  assert.equal(view.attempts[0].accepted, true);
  const journal = restarted.verifyJournal();
  assert.equal(journal.remediations, 1);
  assert.equal(journal.closures, 1);
  assert.deepEqual(restarted.remediations().map(item => item.id), [ticket.id]);
});
