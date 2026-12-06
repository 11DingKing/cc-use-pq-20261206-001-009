import { evaluate, windowBounds } from '../gate/review.js';
import { staticFindings } from '../gate/authorize.js';
import { check, digest, hex, id, parse, shape, stable, time } from '../lib/format.js';
import { policy } from '../lib/policy.js';
import { enforceReleaseGate } from './remediation.js';
import { freezeInputs, retake, select } from './records.js';
import { state } from './store.js';
import { event } from './timeline.js';

export function seed(q, authority, raw, at) {
  time(at, 'initialization time');
  const active = policy(raw, authority);
  for (const rule of active.rules.values()) {
    if (!rule.enabled) continue;
    check(!staticFindings(authority, authority.routes.get(rule.route), rule).length,
      'baseline', 'Initial enabled route is inconsistent with its authorization');
  }
  putPolicy(q, active);
  q.run('INSERT INTO workspace VALUES (1,?,?,?,?,?,?)', stable(authority.document), authority.digest,
    active.digest, null, null, at);
  event(q, at, 'initialized', active.digest, { registry: authority.digest });
  return { registry: authority.digest, active: active.digest };
}

function putPolicy(q, compiled) {
  q.run('INSERT INTO policies VALUES (?,?,?)', compiled.document.id, compiled.digest, stable(compiled.document));
}

export function loadPolicy(q, authority, hash) {
  const row = q.get('SELECT * FROM policies WHERE digest=?', hex(hash, 'policy digest'));
  check(row, 'policy-missing', 'Policy is missing');
  const content = policy(parse(row.document, 'stored policy'), authority);
  check(content.digest === row.digest && content.document.id === row.id, 'policy-integrity', 'Stored policy is inconsistent');
  return content;
}

export function stage(q, authority, context, raw, at) {
  const planned = policy(raw, authority);
  const prior = q.get('SELECT digest FROM policies WHERE id=?', planned.document.id);
  if (prior) {
    check(prior.digest === planned.digest, 'policy-conflict', 'Policy ID is already in use');
    check(context.staged === planned.digest, 'policy-frozen', 'An earlier policy cannot be restaged');
    return { digest: planned.digest, duplicate: true, stagedAt: context.stage_at };
  }
  putPolicy(q, planned);
  q.run('UPDATE workspace SET staged=?, stage_at=? WHERE id=1', planned.digest, at);
  event(q, at, 'staged', planned.digest, { active: context.active, previousCandidate: context.staged });
  return { digest: planned.digest, duplicate: false, stagedAt: at };
}

function currentResult(q, authority, context, window) {
  check(context.staged, 'no-candidate', 'Stage a policy before reviewing');
  const active = loadPolicy(q, authority, context.active);
  const candidate = loadPolicy(q, authority, context.staged);
  const observations = {
    active: select(q, authority, active.digest, window),
    candidate: select(q, authority, candidate.digest, window, context.stage_at),
  };
  const summary = evaluate(authority, active, candidate, window, observations, context.stage_at);
  return { ...summary, bindings: freezeInputs(observations) };
}

export function review(q, authority, context, raw, at) {
  shape(raw, ['from', 'through'], 'review period');
  const window = windowBounds(raw.from, raw.through, at);
  const entry = currentResult(q, authority, context, window);
  const change = q.run('INSERT OR IGNORE INTO reviews VALUES (?,?,?,?,?,?,?,?,?)', entry.digest,
    context.active, context.staged, window.from, window.through, context.stage_at, at,
  stable(entry.report), stable(entry.bindings));
  if (change.changes) event(q, at, 'reviewed', entry.digest, { candidate: context.staged, blockers: entry.report.blockers });
  return { digest: entry.digest, report: entry.report, duplicate: !change.changes };
}

function frozen(q, reference) {
  const row = q.get('SELECT * FROM reviews WHERE digest=?', hex(reference, 'review digest'));
  check(row, 'review-missing', 'Review is missing');
  const report = parse(row.report, 'stored review', 12_000_000);
  check(digest(report) === row.digest && report.active === row.active && report.candidate === row.candidate &&
    report.window.from === row.captured_from && report.window.through === row.captured_until && report.stagedAt === row.stage_at,
    'review-integrity', 'Stored review differs from its original summary');
  const bindings = parse(row.references_json, 'stored input references');
  shape(bindings, ['active', 'candidate'], 'stored inputs');
  return { row, report, bindings };
}

export function historical(q, authority, reference) {
  const recorded = frozen(q, reference);
  const { row, bindings } = recorded;
  const window = windowBounds(row.captured_from, row.captured_until, row.reviewed_at, false);
  const active = loadPolicy(q, authority, row.active);
  const candidate = loadPolicy(q, authority, row.candidate);
  const seen = new Map();
  const rebuilt = evaluate(authority, active, candidate, window, {
    active: retake(q, authority, bindings.active, active.digest, window, null, seen),
    candidate: retake(q, authority, bindings.candidate, candidate.digest, window, row.stage_at, seen),
  }, row.stage_at);
  check(rebuilt.digest === reference && [...seen.values()].every(item => item.arrived <= row.reviewed_at),
    'review-integrity', 'Reconstructed evidence differs from the frozen review');
  const approval = q.get('SELECT * FROM releases WHERE review=?', reference) ?? null;
  if (approval) {
    check(approval.before === row.active && approval.after === row.candidate && approval.approved >= row.reviewed_at,
      'release-integrity', 'Release points to an unexpected review');
    check(!rebuilt.report.blockers.length, 'release-integrity', 'Release depends on a blocked review');
    windowBounds(window.from, window.through, approval.approved);
  }
  return { digest: reference, report: rebuilt.report, reviewAt: row.reviewed_at, stagedAt: row.stage_at,
    bindings, approval, packets: [...seen.values()].map(item => item.packet) };
}

export function approve(q, authority, context, raw, at) {
  shape(raw, ['review', 'expectedActive', 'operator'], 'approval');
  const operator = id(raw.operator, 'operator');
  const expected = hex(raw.expectedActive, 'expected active policy');
  const proof = historical(q, authority, raw.review);
  check(proof.report.active === expected, 'active-mismatch', 'Approval names a different baseline');
  if (proof.approval) {
    check(context.active === proof.approval.after && proof.approval.operator === operator,
      'approval-conflict', 'This approval was already recorded with other facts');
    return { review: raw.review, active: context.active, duplicate: true };
  }
  check(context.active === expected && context.staged === proof.report.candidate && context.stage_at === proof.stagedAt,
    'changed-candidate', 'Active or staged policy changed after review');
  const latest = currentResult(q, authority, context, windowBounds(proof.report.window.from, proof.report.window.through, at));
  check(latest.digest === raw.review, 'stale-review', 'Evidence changed after review');
  check(!latest.report.blockers.length, 'review-blocked', 'Review has unresolved issues');
  // Remediations attached to this exact candidate generation must be closed.
  // Historical closures for older policies never satisfy a new release on their own.
  const gate = enforceReleaseGate(q, context.staged);
  q.run('INSERT INTO releases(review,before,after,operator,approved) VALUES (?,?,?,?,?)',
    raw.review, expected, context.staged, operator, at);
  q.run('UPDATE workspace SET active=staged, staged=NULL, stage_at=NULL WHERE id=1');
  event(q, at, 'approved', raw.review, { before: expected, after: context.staged, operator,
    remediations: gate.closed.map(item => item.id) });
  return { review: raw.review, active: context.staged, duplicate: false, remediationGate: gate };
}

export function dashboard(q) {
  const context = state(q);
  return {
    registry: context.matter, active: context.active, candidate: context.staged,
    stageAt: context.stage_at, lastOperation: context.clock,
    batches: q.get('SELECT count(*) AS count FROM batches').count,
    reviews: q.get('SELECT count(*) AS count FROM reviews').count,
    releases: q.get('SELECT count(*) AS count FROM releases').count,
    remediations: q.get('SELECT count(*) AS count FROM remediations').count,
    openRemediations: q.get("SELECT count(*) AS count FROM remediations WHERE status='open'").count,
    rejectedClosures: q.get('SELECT count(*) AS count FROM remediation_attempts WHERE accepted=0').count,
  };
}
