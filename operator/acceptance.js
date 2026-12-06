import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { verifyReviewPackage } from '../evidence/export.js';
import { initialize, workspace } from './workspace.js';
import { PRIMARY, sample, SECONDARY, START } from './example.js';

const assets = sample();
const dir = mkdtempSync(join(tmpdir(), 'case-transfer-demo-'));
const db = join(dir, 'demo.db');
let now = START;
const clock = () => now;
const { directory, baseline, item, packet, candidate } = assets;
const transfer = (prefix, at) => [
  item(prefix + '-routine', PRIMARY, 'routine', at),
  item(prefix + '-retry', PRIMARY, 'retry', at + 1),
  item(prefix + '-secondary', SECONDARY, 'routine', at + 2),
];

function perform(api, active, authorityDigest) {
  now += 25;
  api.import(packet('baseline-captures', baseline, now, transfer('baseline', now - 10)));
  now += 5;
  const earlierPolicy = candidate('draft', [PRIMARY, { fields: ['case-token', 'private-contact'] }]);
  api.stage(earlierPolicy);
  now += 25;
  const evidence = transfer('draft', now - 10);
  evidence[1].hops[0].fields = ['case-token', 'private-contact'];
  api.import(packet('draft-captures', earlierPolicy, now, evidence));
  const bounds = { from: START, through: now };
  const earlier = api.review(bounds);
  assert.deepEqual(earlier.report.blockers, [PRIMARY]);
  assert.throws(() => api.approve({ review: earlier.digest, expectedActive: active, operator: 'reviewer' }),
    { code: 'review-blocked' });
  assert.equal(api.status().active, active);

  now += 10;
  const fixed = candidate('fixed', [PRIMARY, { fields: ['case-token', 'document-type'] }]);
  const choice = api.stage(fixed);
  now += 20;
  const tests = transfer('fixed', now - 8);
  api.import(packet('first-pass', fixed, now, [tests[0], tests[2]]));
  const nextWindow = { from: START, through: now };
  const incomplete = api.review(nextWindow);
  assert.deepEqual(incomplete.report.routes.find(row => row.route === PRIMARY).missing, ['retry']);
  now += 5;
  const added = packet('late-retry', fixed, now, [tests[1]]);
  const imported = api.import(added);
  assert.equal(api.import(added).duplicate, true);
  assert.equal(api.observations(imported.digest).exchanges[0].scenario, 'retry');
  assert.throws(() => api.approve({ review: incomplete.digest, expectedActive: active, operator: 'reviewer' }),
    { code: 'stale-review' });
  const cleared = api.review(nextWindow);
  assert.deepEqual(cleared.report.blockers, []);
  const comparison = api.compare(earlier.digest, cleared.digest, PRIMARY);
  assert.ok(comparison.noLongerObserved.some(outcome => outcome.code === 'unauthorized-field'));
  assert.equal(comparison.scenarios.find(row => row.scenario === 'retry').status, 'observed-safe');
  assert.equal(api.approve({ review: cleared.digest, expectedActive: active, operator: 'reviewer' }).active, choice.digest);

  const exported = api.export(earlier.digest);
  const proof = verifyReviewPackage(exported, { registry: authorityDigest, review: earlier.digest });
  assert.deepEqual(proof.report.blockers, [PRIMARY]);
  const journal = api.verifyJournal();
  assert.equal(journal.releases, 1);
  return { previous: earlier.digest, accepted: cleared.digest, activePolicy: choice.digest, journal: journal.head };
}

try {
  const { active, registry } = initialize(db, directory, baseline, clock);
  const api = workspace(db, clock);
  let result;
  try {
    result = perform(api, active, registry);
  } finally {
    api.close();
  }
  const restarted = workspace(db, clock);
  try {
    const old = restarted.report(result.previous);
    const current = restarted.report(result.accepted);
    assert.deepEqual(old.report.blockers, [PRIMARY]);
    assert.equal(current.approval.after, result.activePolicy);
    assert.equal(restarted.verifyJournal(result.journal).releases, 1);
    process.stdout.write(JSON.stringify({ blockedRoute: PRIMARY, lateEvidenceRequiredReview: true,
      approvedRoutes: current.report.routes.length, historicalRebuilt: true, releases: 1 }, null, 2) + '\n');
  } finally {
    restarted.close();
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
