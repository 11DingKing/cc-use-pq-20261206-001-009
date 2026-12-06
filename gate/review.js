import { check, compare, digest, time } from '../lib/format.js';
import { policiesDiffer, ruleIdentity } from '../lib/policy.js';
import { judge, staticFindings } from './authorize.js';

const MAX_WINDOW = 48 * 60 * 60 * 1000;
const MAX_RELEASE_AGE = 3 * 60 * 60 * 1000;
export const MAX_OBSERVATIONS = 2048;

export function windowBounds(from, through, now, requireRecent = true) {
  time(from, 'window start');
  time(through, 'window end');
  time(now, 'review time');
  check(from < through && through <= now && through - from <= MAX_WINDOW, 'review-window', 'Window is invalid');
  check(!requireRecent || now - through <= MAX_RELEASE_AGE, 'review-window-stale', 'Window is too old for current publication');
  return { from, through };
}

function grouping(items, set) {
  const result = new Map();
  for (const { payload, batch, collector } of items) {
    if (!set.has(payload.route)) continue;
    if (!result.has(payload.route)) result.set(payload.route, new Map());
    const scenarios = result.get(payload.route);
    const values = scenarios.get(payload.scenario) ?? [];
    values.push({ payload, batch, collector });
    scenarios.set(payload.scenario, values);
  }
  return result;
}

function reference(item) {
  return { batch: item.batch, collector: item.collector, exchange: item.payload.id, at: item.payload.capturedAt };
}

function routeReview(authority, route, baseline, candidate, current, earlier) {
  const findings = staticFindings(authority, route, candidate);
  const scenarios = [];
  const relevant = new Set([...route.scenarios, ...current.keys(), ...earlier.keys()]);
  for (const name of [...relevant].sort(compare)) {
    const observed = (current.get(name) ?? []).map(item => ({
      ...reference(item), ...judge(authority, route, candidate, item.payload),
    }));
    const previous = (earlier.get(name) ?? []).map(item => ({
      ...reference(item), ...judge(authority, route, baseline, item.payload),
    }));
    const sample = observed.filter(entry => entry.outcome === 'confirmed').length;
    const denied = observed.some(entry => entry.outcome === 'violation');
    const previouslySafe = previous.some(entry => entry.outcome === 'confirmed') &&
      !previous.some(entry => entry.outcome === 'violation');
    scenarios.push({
      name, required: route.scenarios.includes(name), sample, denied,
      status: denied ? 'violation' : sample ? 'observed-safe' : 'insufficient-evidence',
      regression: previouslySafe && (denied || !sample),
      observed, previous,
    });
  }
  const unexplained = scenarios.filter(series => series.required && series.status !== 'observed-safe');
  const violations = scenarios.filter(series => series.denied).map(series => series.name);
  return {
    route: route.id, recipient: route.recipient, previousRule: ruleIdentity(baseline), proposedRule: ruleIdentity(candidate),
    findings, scenarios, violations, missing: unexplained.map(series => series.name),
    eligible: !findings.length && !unexplained.length && !violations.length,
  };
}

export function evaluate(authority, active, candidate, window, observations, stagedAt) {
  check(observations.active.length + observations.candidate.length <= MAX_OBSERVATIONS,
    'review-volume', 'Choose a narrower review window');
  const all = new Set(authority.routes.keys());
  const comparison = grouping(observations.active, all);
  const incoming = grouping(observations.candidate, all);
  const changed = policiesDiffer(active, candidate, authority);
  const routes = [...authority.routes.values()].map(route =>
    routeReview(authority, route, active.rules.get(route.id), candidate.rules.get(route.id),
      incoming.get(route.id) ?? new Map(), comparison.get(route.id) ?? new Map()));
  const required = new Set(changed);
  // Even an unchanged route blocks if the candidate run reports a forbidden transmission.
  const blockers = routes.flatMap(route => {
    const needsEvidence = required.has(route.route) || candidate.rules.get(route.route)?.enabled === true;
    const disabled = candidate.rules.get(route.route)?.enabled !== true;
    if (disabled && route.violations.length === 0) {
      return []; // A deliberate shutdown does not require a successful delivery.
    }
    return (needsEvidence && !route.eligible) || route.violations.length ? [route.route] : [];
  });
  const report = {
    registry: authority.digest, active: active.digest, candidate: candidate.digest,
    window, stagedAt, changed, blockers, routes,
  };
  return { report, digest: digest(report) };
}
