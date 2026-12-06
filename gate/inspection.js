import { check, compare, id, number } from '../lib/format.js';
import { staticFindings } from './authorize.js';
import { ruleIdentity } from '../lib/policy.js';

function activeDifference(before, candidate) {
  const fields = new Set([...(before?.fields ?? []), ...(candidate?.fields ?? [])]);
  const added = [];
  const removed = [];
  for (const field of [...fields].sort(compare)) {
    if (!before?.fields.includes(field)) added.push(field);
    if (!candidate?.fields.includes(field)) removed.push(field);
  }
  const settings = ['target', 'pin', 'method', 'minTls', 'mutual', 'enabled'];
  const modified = settings.filter(key =>
    JSON.stringify(before?.[key]) !== JSON.stringify(candidate?.[key]));
  return { addedFields: added, removedFields: removed, modified };
}

export function planPreview(authority, baseline, candidate) {
  const changes = [];
  for (const route of authority.routes.values()) {
    const before = baseline.rules.get(route.id);
    const after = candidate.rules.get(route.id);
    if (ruleIdentity(before) === ruleIdentity(after)) continue;
    const disabled = !after?.enabled;
    changes.push({
      route: route.id, recipient: route.recipient, eligibleConfiguration: disabled ||
        staticFindings(authority, route, after).length === 0,
      disabled, staticFindings: disabled ? [] : staticFindings(authority, route, after),
      requiresScenarios: disabled ? [] : route.scenarios,
      ...activeDifference(before, after),
    });
  }
  return { active: baseline.digest, candidate: candidate.digest, changes };
}

function describeSeries(series) {
  const tally = { confirmed: 0, unconfirmed: 0, violation: 0 };
  const limits = new Map();
  for (const record of series.observed) {
    tally[record.outcome] += 1;
    for (const finding of record.findings) {
      limits.set(finding.code, (limits.get(finding.code) ?? 0) + 1);
    }
  }
  return { name: series.name, required: series.required, status: series.status, tally,
    issueCounts: [...limits].sort(([a], [b]) => compare(a, b)).map(([code, count]) => ({ code, count })) };
}

export function routeExplanation(previous, requested, selector, after, limit) {
  const routeId = id(requested, 'route');
  number(after, 0, Number.MAX_SAFE_INTEGER, 'observation offset');
  number(limit, 1, 128, 'observation page size');
  const route = previous.report.routes.find(item => item.route === routeId);
  check(route, 'route', 'Route does not occur in the selected review');
  const selected = selector ? [route.scenarios.find(item => item.name === id(selector, 'scenario'))] : route.scenarios;
  check(selected.every(Boolean), 'scenario', 'Scenario does not occur in the selected review');
  const entries = selected.flatMap(series => series.observed.map(record => ({ scenario: series.name, ...record })));
  entries.sort((a, b) => a.at - b.at || compare(a.collector, b.collector) || compare(a.exchange, b.exchange));
  const page = entries.slice(after, after + limit);
  const hasMore = entries.length > after + limit;
  return {
    review: previous.digest, route: routeId, recipient: route.recipient, approval: previous.approval,
    staticFindings: route.findings, missing: route.missing, violations: route.violations,
    blocked: previous.report.blockers.includes(routeId), scenarios: selected.map(describeSeries),
    entries: page, next: after + page.length, hasMore,
  };
}
