import assert from 'node:assert/strict';
import test from 'node:test';
import { verifyReviewPackage } from '../evidence/export.js';
import { findCase, findRoute, cleanReview, PRIMARY, SECONDARY, START, work } from './harness.js';

test('findings show the precise signed hop while pending unrelated routes stay separate', t => {
  const scene = work(t);
  const { api, model, identity } = scene;
  const candidate = scene.stage('draft', [PRIMARY, { fields: ['case-token', 'private-contact'] }]);
  scene.step();
  const observed = scene.cases('draft');
  observed[1].hops[0].fields = ['case-token', 'private-contact'];
  const incoming = api.import(model.packet('observed-draft', candidate.digest, scene.clock(), observed));
  const evaluation = api.review(scene.window());
  assert.deepEqual(evaluation.report.blockers, [PRIMARY]);
  assert.equal(findRoute(evaluation.report, SECONDARY).eligible, true);
  const responsible = findCase(findRoute(evaluation.report), 'retry').observed[0];
  assert.equal(responsible.batch, incoming.digest);
  assert.deepEqual(responsible.findings, [{ code: 'unauthorized-field', details: ['private-contact'], hop: 0 }]);
  const queried = api.observations(incoming.digest);
  assert.deepEqual(queried.exchanges.find(entry => entry.id === 'draft-retry').states, ['transmitted']);
  assert.throws(() => api.approve({ review: evaluation.digest, expectedActive: identity.active, operator: 'lead' }),
    { code: 'review-blocked' });
  assert.equal(api.status().active, identity.active);
  assert.deepEqual(api.preview().changes[0].addedFields, ['private-contact']);
  const explanation = api.explain(evaluation.digest, PRIMARY, 'retry');
  assert.equal(explanation.blocked, true);
  assert.equal(explanation.scenarios[0].issueCounts[0].count, 1);
  assert.equal(explanation.entries[0].exchange, 'draft-retry');
});

test('late capture changes an open decision without rewriting earlier material', t => {
  const scene = work(t);
  const { api, model, identity } = scene;
  const selected = scene.stage('draft', [PRIMARY, { fields: ['case-token', 'document-type'] }]);
  scene.step();
  const [routine, retry, ordinary] = scene.cases('isolated');
  api.import(model.packet('before-retry', selected.digest, scene.clock(), [routine, ordinary]));
  const bounds = scene.window();
  const earlier = api.review(bounds);
  assert.equal(findCase(findRoute(earlier.report), 'retry').status, 'insufficient-evidence');
  const earlierAnchor = api.verifyJournal();
  scene.step();
  api.import(model.packet('late-retry', selected.digest, scene.clock(), [retry]));
  const restarted = scene.restart();
  assert.throws(() => restarted.approve({ review: earlier.digest, expectedActive: identity.active, operator: 'lead' }),
    { code: 'stale-review' });
  const latest = restarted.review(bounds);
  assert.notEqual(latest.digest, earlier.digest);
  assert.deepEqual(latest.report.blockers, []);
  assert.deepEqual(restarted.report(earlier.digest).report, earlier.report);
  const launch = restarted.approve({ review: latest.digest, expectedActive: identity.active, operator: 'lead' });
  assert.equal(launch.active, selected.digest);
  assert.equal(launch.duplicate, false);
  assert.equal(restarted.approve({ review: latest.digest, expectedActive: identity.active, operator: 'lead' }).duplicate, true);
  assert.throws(() => restarted.approve({ review: latest.digest, expectedActive: identity.active, operator: 'other' }),
    { code: 'approval-conflict' });
  assert.equal(restarted.verifyJournal().releases, 1);
  assert.throws(() => restarted.verifyJournal(earlierAnchor.head), { code: 'journal-head' });
});

test('a later unsafe observation invalidates a formerly eligible review without averaging away the failure', t => {
  const scene = work(t);
  const { api, model, identity } = scene;
  const { staged, result } = cleanReview(scene);
  const bounds = result.report.window;
  scene.step();
  const leaked = model.item('alternate-case', PRIMARY, 'retry', bounds.through - 8, { fields: ['case-token', 'private-contact'] });
  api.import(model.packet('late-leak', staged.digest, scene.clock(), [leaked]));
  assert.throws(() => api.approve({ review: result.digest, expectedActive: identity.active, operator: 'lead' }),
    { code: 'stale-review' });
  const current = api.review(bounds);
  const series = findCase(findRoute(current.report), 'retry');
  assert.equal(series.sample, 1);
  assert.equal(series.denied, true);
  assert.equal(series.status, 'violation');
  assert.deepEqual(api.report(result.digest).report.blockers, []);
  assert.deepEqual(current.report.blockers, [PRIMARY]);
  const facts = api.compare(result.digest, current.digest, PRIMARY);
  assert.equal(facts.publishable, false);
  assert.ok(facts.newFindings.some(finding => finding.code === 'unauthorized-field'));
});

test('disabling a route needs no successful transfer but never legitimizes a sent field', t => {
  const scene = work(t);
  const { api, model } = scene;
  const candidate = scene.stage('shutdown', [PRIMARY, { enabled: false }]);
  scene.step();
  const [ordinary, , secondary] = scene.cases('shutdown');
  const refused = { ...ordinary, hops: [{ ...ordinary.hops[0], state: 'policy-blocked', tls: null, fields: [], response: null }] };
  api.import(model.packet('safe-stop', candidate.digest, scene.clock(), [refused, secondary]));
  const prepared = api.review(scene.window());
  assert.deepEqual(prepared.report.changed, [PRIMARY]);
  assert.deepEqual(prepared.report.blockers, []);
  assert.equal(findCase(findRoute(prepared.report), 'routine').observed[0].terminal, 'policy-blocked');
  assert.deepEqual(api.preview().changes[0].requiresScenarios, []);
  const late = { ...ordinary, id: 'unintended-send' };
  api.import(model.packet('actual-send', candidate.digest, scene.clock(), [late]));
  const reported = api.review(scene.window());
  assert.deepEqual(reported.report.blockers, [PRIMARY]);
  assert.ok(findCase(findRoute(reported.report), 'routine').observed.some(entry =>
    entry.findings.some(finding => finding.code === 'disabled-rule-transmitted')));
});

test('baseline regression only comes from matching prior scenario evidence', t => {
  const scene = work(t);
  const { api, model } = scene;
  scene.step();
  const prior = scene.cases('baseline');
  api.import(model.packet('earlier-run', model.baseline, scene.clock(), prior));
  const staged = scene.stage('draft');
  scene.step();
  const [main, , external] = scene.cases('current');
  api.import(model.packet('current-run', staged.digest, scene.clock(), [main, external]));
  const result = api.review(scene.window());
  const heritage = findRoute(result.report);
  assert.equal(findCase(heritage, 'routine').regression, false);
  assert.equal(findCase(heritage, 'retry').regression, true);
  assert.equal(findCase(heritage, 'retry').previous[0].exchange, 'baseline-retry');
  assert.deepEqual(heritage.missing, ['retry']);
  const overview = api.explain(result.digest, PRIMARY, null, 0, 1);
  assert.equal(overview.entries[0].exchange, 'current-main');
  assert.equal(overview.next, 1);
  assert.throws(() => api.explain(result.digest, PRIMARY, 'large'), { code: 'scenario' });
  assert.equal(api.verifyJournal().reviews, 1);
});

test('a valid independent review package can be checked after staging and approval advance', t => {
  const scene = work(t);
  const { api, identity } = scene;
  const { staged, result } = cleanReview(scene);
  const document = api.export(result.digest);
  const anchors = { registry: identity.registry, review: result.digest };
  const good = verifyReviewPackage(document, anchors);
  assert.deepEqual(good.report, result.report);
  assert.equal(good.packets, 1);
  const omitted = structuredClone(document);
  omitted.bindings.candidate.pop();
  assert.throws(() => verifyReviewPackage(omitted, anchors), { code: 'proof-review' });
  const extra = structuredClone(document);
  extra.packets.push(extra.packets[0]);
  assert.throws(() => verifyReviewPackage(extra, anchors), { code: 'duplicate' });
  const rearranged = structuredClone(document);
  rearranged.bindings.candidate.reverse();
  assert.deepEqual(verifyReviewPackage(rearranged, anchors).report, result.report);
  const stageTime = structuredClone(document);
  stageTime.stagedAt -= 1;
  assert.throws(() => verifyReviewPackage(stageTime, anchors), { code: 'proof-review' });
  assert.throws(() => verifyReviewPackage(document, { ...anchors, registry: 'c'.repeat(64) }), { code: 'proof-anchor' });
  api.approve({ review: result.digest, expectedActive: identity.active, operator: 'lead' });
  scene.step();
  scene.stage('afterward');
  assert.equal(api.report(result.digest).approval.after, staged.digest);
  assert.deepEqual(verifyReviewPackage(api.export(result.digest), anchors).report, result.report);
});

test('older windows still support historical reconstruction but not a new approval', t => {
  const scene = work(t);
  const { api, identity } = scene;
  const { result } = cleanReview(scene);
  scene.clockAt(START + 3 * 60 * 60 * 1000 + 21);
  assert.throws(() => api.approve({ review: result.digest, expectedActive: identity.active, operator: 'lead' }),
    { code: 'review-window-stale' });
  assert.throws(() => api.review(result.report.window), { code: 'review-window-stale' });
  assert.deepEqual(api.report(result.digest).report, result.report);
  assert.equal(api.status().active, identity.active);
});
