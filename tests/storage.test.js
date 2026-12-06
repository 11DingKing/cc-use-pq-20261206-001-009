import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { stable } from '../lib/format.js';
import { initialize, workspace } from '../operator/workspace.js';
import { cleanReview, PRIMARY, SECONDARY, TERTIARY, sample, work } from './harness.js';

const CLI = fileURLToPath(new URL('../operator/main.js', import.meta.url));

function tool(options) {
  const result = spawnSync(process.execPath, [CLI, ...options], { encoding: 'utf-8', timeout: 5000 });
  if (result.error) throw result.error;
  if (result.status === 0) return { status: 0, data: JSON.parse(result.stdout) };
  const errors = result.stderr.split('\n').filter(line => line.startsWith('{'));
  assert.equal(errors.length, 1, result.stderr);
  assert.equal(result.stdout, '');
  return { status: result.status, error: JSON.parse(errors[0]) };
}

function change(path, statement, ...parameters) {
  const connection = new DatabaseSync(path);
  try {
    assert.ok(connection.prepare(statement).run(...parameters).changes);
  } finally {
    connection.close();
  }
}

test('duplicates are idempotent and conflicts roll back the whole newly admitted packet', t => {
  const scene = work(t);
  const { api, model } = scene;
  const selected = scene.stage('proposal');
  scene.step();
  const [routine, retry, external] = scene.cases('initial');
  const signed = model.packet('import-once', selected.digest, scene.clock(), [retry]);
  const accepted = api.import(signed);
  assert.equal(accepted.duplicate, false);
  assert.deepEqual(api.import(signed), { ...accepted, duplicate: true });
  const colliding = model.packet('import-once', selected.digest, scene.clock(), [routine, retry]);
  assert.throws(() => api.import(colliding), { code: 'batch-conflict' });
  const entire = model.packet('new-batch', selected.digest, scene.clock(), [routine, retry]);
  assert.throws(() => api.import(entire), { code: 'exchange-conflict' });
  assert.equal(api.status().batches, 1);
  const next = model.packet('authorized-rest', selected.digest, scene.clock(), [routine, external]);
  assert.equal(api.import(next).exchanges, 2);
  assert.deepEqual(api.review(scene.window()).report.blockers, []);
  assert.equal(api.timeline().events.filter(item => item.event === 'admitted').length, 2);
});

test('an observation for the wrong policy or the wrong time cannot establish publication coverage', t => {
  const scene = work(t);
  const { api, model } = scene;
  scene.step();
  const earlier = scene.cases('too-early');
  const candidate = scene.stage('intended');
  const unknown = model.packet('not-registered', 'c'.repeat(64), scene.clock(), earlier);
  assert.throws(() => api.import(unknown), { code: 'observation-policy' });
  assert.equal(api.status().batches, 0);
  api.import(model.packet('prior-observations', candidate.digest, scene.clock(), earlier));
  scene.step();
  const later = scene.cases('valid');
  const snapshot = scene.window();
  const future = model.packet('future', candidate.digest, scene.clock() + 1, scene.cases('later-proof'));
  assert.throws(() => api.import(future), { code: 'future-batch' });
  api.import(model.packet('actual', candidate.digest, scene.clock(), [later[2]]));
  const review = api.review(snapshot);
  assert.deepEqual(review.report.blockers, [PRIMARY]);
  assert.deepEqual(review.report.routes.find(item => item.route === PRIMARY).missing, ['retry', 'routine']);
  scene.step();
  assert.equal(api.observations(api.import(future).digest).exchanges.length, 3);
});


test('stage retries cannot restage an abandoned policy or change a locked identifier', t => {
  const scene = work(t);
  const prior = scene.stage('first', [PRIMARY, { fields: ['case-token', 'document-type'] }]);
  const source = scene.api.stage(prior.document);
  assert.equal(source.duplicate, true);
  assert.equal(source.stagedAt, prior.stagedAt);
  const wrong = scene.model.candidate('first', [PRIMARY, { enabled: false }]);
  assert.throws(() => scene.api.stage(wrong), { code: 'policy-conflict' });
  const { result } = cleanReview(scene);
  scene.step();
  const final = scene.stage('third');
  assert.throws(() => scene.api.stage(prior.document), { code: 'policy-frozen' });
  const approval = { review: result.digest, expectedActive: scene.identity.active, operator: 'lead' };
  assert.throws(() => scene.api.approve(approval), { code: 'changed-candidate' });
  assert.equal(scene.api.status().candidate, final.digest);
  assert.equal(scene.api.verifyJournal().releases, 0);
});

test('journal reconstruction detects damaged mutable state and reference metadata', t => {
  const scene = work(t);
  const { result } = cleanReview(scene);
  scene.api.approve({ review: result.digest, expectedActive: scene.identity.active, operator: 'lead' });
  const verified = scene.api.verifyJournal();
  assert.equal(verified.active, result.report.candidate);
  assert.equal(verified.reviews, 1);
  const one = scene.api.timeline(0, 1);
  assert.equal(one.events[0].event, 'initialized');
  assert.equal(one.hasMore, true);
  assert.equal(scene.api.timeline(one.next, 1).events[0].event, 'staged');
  scene.suspend();
  change(scene.path, 'UPDATE workspace SET active=? WHERE id=1', scene.identity.active);
  const api = scene.restart();
  assert.throws(() => api.verifyJournal(verified.head), { code: 'journal-projection' });
  assert.deepEqual(api.report(result.digest).report, result.report);
  change(scene.path, "UPDATE journal SET extra='{}' WHERE event='approved'");
  assert.throws(() => api.verifyJournal(), { code: 'journal-integrity' });
});

test('reconstruction detects both lost and mismatched indexes or altered stored observation', t => {
  const scene = work(t);
  const { result, evidence } = cleanReview(scene);
  scene.suspend();
  change(scene.path, 'UPDATE exchanges SET scenario=? WHERE identifier=?', 'large', 'candidate-main');
  assert.throws(() => scene.restart().review(result.report.window), { code: 'batch-index' });
  change(scene.path, 'UPDATE exchanges SET scenario=? WHERE identifier=?', 'routine', 'candidate-main');
  change(scene.path, 'DELETE FROM exchanges WHERE identifier=?', 'candidate-retry');
  assert.throws(() => scene.restart().report(result.digest), { code: 'batch-index' });
  assert.throws(() => scene.api.observations(evidence.digest), { code: 'batch-index' });
});

test('concurrent handles see the same state and rejected backwards-time writes preserve the ledger', t => {
  const scene = work(t);
  const second = workspace(scene.path, scene.clock);
  try {
    const { result, staged } = cleanReview(scene);
    assert.equal(second.status().candidate, staged.digest);
    const after = scene.step();
    const approval = { review: result.digest, expectedActive: scene.identity.active, operator: 'lead' };
    second.approve(approval);
    assert.equal(scene.api.status().active, staged.digest);
    assert.equal(scene.api.approve(approval).duplicate, true);
    assert.equal(scene.api.verifyJournal().releases, 1);
    const verdict = second.verifyJournal();
    scene.clockAt(after - 1);
    assert.throws(() => scene.api.stage(scene.model.candidate('backwards')), { code: 'clock-regression' });
    assert.deepEqual(second.verifyJournal(), verdict);
  } finally {
    second.close();
  }
});

test('public commands operate against JSON and portable review needs no database', t => {
  const scene = work(t);
  const { root } = scene;
  const model = sample(Date.now());
  const doc = (name, value) => {
    const path = join(root, name);
    writeFileSync(path, stable(value) + '\n');
    return path;
  };
  const db = join(root, 'cli.db');
  const reg = doc('policy-directory.json', model.directory);
  const base = doc('baseline.json', model.baseline);
  const created = tool(['init', '--db', db, '--registry', reg, '--baseline', base]);
  assert.equal(created.status, 0);
  const act = (name, ...args) => tool([name, '--db', db, ...args]);
  if (process.platform !== 'win32') assert.equal(statSync(db).mode & 0o777, 0o600);
  const staged = act('stage', '--input', doc('planned.json', model.candidate('via-cli')));
  assert.equal(staged.status, 0);
  const now = Date.now();
  const mark = Math.max(now, staged.data.stagedAt);
  const capture = [
    model.item('cli-local', PRIMARY, 'routine', mark),
    model.item('cli-retry', PRIMARY, 'retry', mark),
    model.item('cli-peer', SECONDARY, 'routine', mark),
  ];
  const signed = doc('capture.json', model.packet('cli-run', staged.data.digest, mark + 1, capture));
  const imported = act('import', '--input', signed);
  assert.equal(imported.data.exchanges, 3);
  const bounds = doc('period.json', { from: staged.data.stagedAt, through: Date.now() });
  const report = act('review', '--input', bounds);
  assert.deepEqual(report.data.report.blockers, []);
  assert.equal(act('status').data.batches, 1);
  assert.equal(act('preview').data.candidate, staged.data.digest);
  const { result } = cleanReview(scene);
  const proof = doc('package.json', scene.api.export(result.digest));
  const anchors = doc('anchors.json', { registry: scene.identity.registry, review: result.digest });
  const verification = tool(['verify-package', '--input', proof, '--anchors', anchors]);
  assert.equal(verification.status, 0);
  assert.equal(verification.data.digest, result.digest);
  assert.deepEqual(verification.data.report.blockers, []);
  assert.equal(act('journal', '--limit', '0').error.code, 'number');
  assert.equal(act('verify').data.candidate, staged.data.digest);
});

test('an unknown baseline database or a policy that breaks its charter is rejected', t => {
  const scene = work(t);
  const path = join(scene.root, 'unknown.db');
  writeFileSync(path, '');
  assert.throws(() => workspace(path), { code: 'database' });
  assert.throws(() => initialize(scene.path, scene.model.directory, scene.model.baseline, scene.clock), { code: 'EEXIST' });
  const unsafe = scene.model.candidate('bad-baseline', [PRIMARY, { mutual: false }]);
  assert.throws(() => initialize(join(scene.root, 'invalid-baseline.db'), scene.model.directory, unsafe, scene.clock), { code: 'baseline' });
  assert.equal(scene.api.status().active, scene.identity.active);
  assert.equal(scene.api.verifyJournal().events, 1);
});

test('remediation commands are operable end to end through the CLI', t => {
  const scene = work(t);
  const { root } = scene;
  const model = sample(Date.now());
  const doc = (name, value) => {
    const path = join(root, name);
    writeFileSync(path, stable(value) + '\n');
    return path;
  };
  const db = join(root, 'cli-remedy.db');
  const reg = doc('remedy-directory.json', model.directory);
  const base = doc('remedy-baseline.json', model.baseline);
  assert.equal(tool(['init', '--db', db, '--registry', reg, '--baseline', base]).status, 0);
  // Stage first, then place every capture a few ms after the real staging time.
  // Offsets stay tiny and there are no sleeps, so issuedAt never overtakes wall clock.
  const flawed = model.candidate('cli-flawed', [TERTIARY, { enabled: true }]);
  const flawedStage = tool(['stage', '--db', db, '--input', doc('cli-flawed.json', flawed)]);
  assert.equal(flawedStage.status, 0);
  const base0 = flawedStage.data.stagedAt;
  // Captures sit at staging time; wall-clock issuance then clears the short retry
  // elapsed window without ever future-dating the signed packet.
  const witness = model.retryItem('cli-witness', TERTIARY, 'retry', base0,
    { retryFields: [], firstElapsed: 1, retryElapsed: 2 });
  const witnessPacket = model.packet('cli-witness-packet', flawed, Date.now(), [witness]);
  const admitted = tool(['import', '--db', db, '--input', doc('cli-witness.json', witnessPacket)]);
  assert.equal(admitted.status, 0);
  const review = tool(['review', '--db', db, '--input',
    doc('cli-window.json', { from: base0 - 1000, through: Date.now() })]);
  assert.equal(review.status, 0);
  assert.ok(review.data.report.blockers.includes(TERTIARY));
  const fixed = model.candidate('cli-fixed',
    [TERTIARY, { enabled: true, fields: ['case-reference', 'document-type'] }]);
  const staged = tool(['stage', '--db', db, '--input', doc('cli-fixed.json', fixed)]);
  assert.equal(staged.status, 0);
  const fixedBase = staged.data.stagedAt;
  const openInput = {
    id: 'cli-remedy', review: review.data.digest, route: TERTIARY, scenario: 'retry',
    witness: { batch: admitted.data.digest, exchange: 'cli-witness' },
    candidatePolicy: staged.data.digest, revisitRule: 'dependency-changed',
  };
  const opened = tool(['open-remediation', '--db', db, '--input', doc('cli-open.json', openInput)]);
  assert.equal(opened.status, 0);
  assert.equal(opened.data.status, 'open');
  // A routine record cannot satisfy the retry remediation.
  const routine = model.item('cli-routine', TERTIARY, 'routine', fixedBase);
  const routinePacket = tool(['import', '--db', db, '--input',
    doc('cli-routine-packet.json', model.packet('cli-routine-packet', fixed, Date.now(), [routine]))]);
  const rejected = tool(['close-remediation', '--db', db, '--input', doc('cli-close-bad.json', {
    id: 'cli-remedy', attempt: 'routine', candidatePolicy: staged.data.digest, operator: 'lead',
    evidence: { batch: routinePacket.data.digest, exchange: 'cli-routine' },
  })]);
  assert.equal(rejected.status, 0);
  assert.equal(rejected.data.accepted, false);
  assert.ok(rejected.data.unmet.includes('retry-condition-replayed'));
  // The genuine retry retest closes it.
  const retest = model.retryItem('cli-retest', TERTIARY, 'retry', fixedBase,
    { firstElapsed: 1, retryElapsed: 2 });
  const retestPacket = tool(['import', '--db', db, '--input',
    doc('cli-retest-packet.json', model.packet('cli-retest-packet', fixed, Date.now(), [retest]))]);
  const closed = tool(['close-remediation', '--db', db, '--input', doc('cli-close-good.json', {
    id: 'cli-remedy', attempt: 'retest', candidatePolicy: staged.data.digest, operator: 'lead',
    evidence: { batch: retestPacket.data.digest, exchange: 'cli-retest' },
  })]);
  assert.equal(closed.status, 0);
  assert.equal(closed.data.accepted, true);
  const detail = tool(['remediation', '--db', db, '--id', 'cli-remedy']);
  assert.equal(detail.data.ticket.status, 'closed');
  assert.equal(detail.data.attempts.length, 2);
  const listed = tool(['remediations', '--db', db, '--candidate', staged.data.digest]);
  assert.equal(listed.data[0].id, 'cli-remedy');
  const ready = tool(['readiness', '--db', db, '--candidate', staged.data.digest]);
  assert.equal(ready.data.releaseBlocked, false);
  assert.equal(ready.data.rejectedAttempts, 1);
});
