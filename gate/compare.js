import { check, compare, id } from '../lib/format.js';

function compareCode(a, b) {
  return compare(a.code, b.code) || (a.hop ?? -1) - (b.hop ?? -1) ||
    compare(a.details.join('/'), b.details.join('/'));
}

function problems(row) {
  const violations = new Map();
  for (const finding of row.findings) violations.set(JSON.stringify(finding), finding);
  for (const series of row.scenarios) {
    for (const observation of series.observed) {
      for (const issue of observation.findings) violations.set(JSON.stringify(issue), issue);
    }
  }
  return violations;
}

function resolution(previous, current) {
  const rows = new Map(current.scenarios.map(item => [item.name, item]));
  const names = new Set([...previous.scenarios.map(item => item.name), ...rows.keys()]);
  return [...names].sort(compare).map(name => {
    const earlier = previous.scenarios.find(item => item.name === name);
    const updated = rows.get(name);
    const before = earlier?.status ?? 'unobserved';
    const after = updated?.status ?? 'unobserved';
    return {
      scenario: name, before, after,
      status: after === 'violation' ? 'issue-observed' :
        after === 'observed-safe' ? 'observed-safe' : 'retest-needed',
      observations: (updated?.observed ?? []).map(({ batch, exchange, outcome }) => ({ batch, exchange, outcome })),
    };
  });
}

export function contrast(before, after, requestedRoute) {
  const route = id(requestedRoute, 'comparison route');
  check(before.report.registry === after.report.registry, 'comparison-registry', 'Reports use different authorizations');
  check(after.reviewAt >= before.reviewAt && after.report.window.through >= before.report.window.through,
    'comparison-order', 'Comparison must follow the order of completed reviews');
  const previous = before.report.routes.find(item => item.route === route);
  const current = after.report.routes.find(item => item.route === route);
  check(previous && current, 'comparison-route', 'Both reviews must cover the selected route');
  const earlier = problems(previous);
  const updated = problems(current);
  const filter = (left, right, shared) => [...left.entries()].filter(([key]) => right.has(key) === shared)
    .map(([, issue]) => issue).sort(compareCode);
  return {
    route, earlier: before.digest, current: after.digest,
    earlierPolicy: before.report.candidate, currentPolicy: after.report.candidate,
    noLongerObserved: filter(earlier, updated, false), continuing: filter(earlier, updated, true),
    newFindings: filter(updated, earlier, false), scenarios: resolution(previous, current),
    publishable: !after.report.blockers.includes(route),
  };
}
