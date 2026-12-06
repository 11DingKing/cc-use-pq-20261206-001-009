import { check, parse, stable } from '../lib/format.js';
import { historical, loadPolicy } from './control.js';
import { loadBatch } from './records.js';
import { state } from './store.js';
import { timeline, verifyTimeline } from './timeline.js';

function checkFact(q, authority, item, view) {
  const reference = item.reference;
  const now = item.happened;
  switch (item.event) {
    case 'initialized':
      check(view.active === null && item.sequence === 1 && item.extra.registry === authority.digest,
        'journal-projection', 'Initialization event is inconsistent');
      loadPolicy(q, authority, reference);
      view.active = reference;
      return;
    case 'staged':
      loadPolicy(q, authority, reference);
      check(view.active === item.extra.active && view.staged === item.extra.previousCandidate,
        'journal-projection', 'Staging does not extend the active state');
      view.staged = reference;
      view.stageAt = now;
      view.policyCount++;
      return;
    case 'admitted': {
      const batch = loadBatch(q, authority, reference);
      check(batch.arrived === now && batch.body.collector === item.extra.collector &&
        batch.body.policy === item.extra.policy && batch.body.exchanges.length === item.extra.exchanges,
        'journal-projection', 'Admission event differs from signed input');
      view.batches++;
      return;
    }
    case 'reviewed': {
      const proof = historical(q, authority, reference);
      check(proof.reviewAt === now && proof.report.active === view.active && proof.report.candidate === view.staged &&
        proof.report.candidate === item.extra.candidate && stable(proof.report.blockers) === stable(item.extra.blockers),
        'journal-projection', 'Review was recorded under different policy state');
      view.reviews++;
      return;
    }
    case 'approved': {
      const proof = historical(q, authority, reference);
      const saved = proof.approval;
      check(saved && !proof.report.blockers.length && proof.stagedAt === view.stageAt,
        'journal-projection', 'Approval has unresolved findings or an unexpected staging anchor');
      check(saved?.before === view.active && saved.after === view.staged && now === saved.approved &&
        stable(item.extra) === stable({ before: saved.before, after: saved.after, operator: saved.operator }),
        'journal-projection', 'Approval does not match its transition');
      view.active = saved.after;
      view.staged = null;
      view.stageAt = null;
      view.releases++;
      return;
    }
    default:
      check(false, 'journal-projection', 'Unknown journal entry');
  }
}

export function inspectIntegrity(q, authority, anchor) {
  const summary = verifyTimeline(q, anchor);
  const projected = { active: null, staged: null, stageAt: null, policyCount: 1, batches: 0, reviews: 0, releases: 0 };
  let cursor = 0;
  while (true) {
    const response = timeline(q, cursor, 64);
    for (const item of response.events) checkFact(q, authority, item, projected);
    if (!response.hasMore) break;
    cursor = response.next;
  }
  const actual = state(q);
  check(actual.active === projected.active && actual.staged === projected.staged && actual.stage_at === projected.stageAt,
    'journal-projection', 'Stored state differs from the journal');
  const counts = q.get(`SELECT (SELECT count(*) FROM policies) policyCount, (SELECT count(*) FROM batches) batches,
    (SELECT count(*) FROM reviews) reviews, (SELECT count(*) FROM releases) releases`);
  for (const [key, count] of Object.entries(counts)) {
    check(count === projected[key], 'journal-projection', 'Store contains records missing from the journal');
  }
  const missing = q.get(`SELECT sequence FROM journal WHERE event='admitted' AND reference NOT IN
    (SELECT digest FROM batches) LIMIT 1`);
  check(!missing, 'journal-projection', 'A journal admission has no corresponding packet');
  const registryDocument = parse(actual.registry, 'stored registry');
  check(stable(registryDocument) === stable(authority.document), 'journal-projection', 'Registry differs from its normalized form');
  return { ...summary, active: projected.active, candidate: projected.staged,
    batches: projected.batches, reviews: projected.reviews, releases: projected.releases };
}
