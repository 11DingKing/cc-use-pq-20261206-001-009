import { minimumTls, sameDestination } from '../lib/endpoint.js';
import { compare } from '../lib/format.js';
import { hasTransmission, retryChain, terminalState } from '../evidence/trace.js';

function result(code, details = []) {
  return { code, details: details.slice().sort(compare) };
}

export function forbidden(fields, route, authority) {
  return fields.filter(field => !route.classes.includes(authority.classes.get(field)));
}

export function staticFindings(authority, route, rule) {
  if (!rule || !rule.enabled) return [result('route-disabled')];
  const findings = [];
  if (!sameDestination(rule.target, route.target)) findings.push(result('configured-destination'));
  if (rule.pin !== route.pin) findings.push(result('configured-peer'));
  if (rule.minTls !== '1.3') findings.push(result('configured-tls'));
  if (!rule.mutual) findings.push(result('configured-client-auth'));
  const disallowed = forbidden(rule.fields, route, authority);
  if (disallowed.length) findings.push(result('configured-fields', disallowed));
  const absent = route.mandatory.filter(field => !rule.fields.includes(field));
  if (absent.length) findings.push(result('configured-required-fields', absent));
  return findings;
}

function transmittedHop(authority, route, rule, hop) {
  const problems = [];
  if (!sameDestination(route.target, hop.target)) problems.push(result('unexpected-destination'));
  if (!rule?.enabled) problems.push(result('disabled-rule-transmitted'));
  if (hop.method !== rule?.method) problems.push(result('unexpected-method'));
  if (!hop.tls.peerVerified || hop.tls.pin !== route.pin) problems.push(result('unapproved-peer'));
  if (!hop.tls.clientVerified || !minimumTls(hop.tls.version, rule?.minTls ?? '1.3') || hop.tls.version !== '1.3') {
    problems.push(result('unapproved-channel'));
  }
  const excessive = forbidden(hop.fields, route, authority);
  if (excessive.length) problems.push(result('unauthorized-field', excessive));
  const unconfigured = hop.fields.filter(field => !rule?.fields.includes(field));
  if (unconfigured.length) problems.push(result('unexpected-field', unconfigured));
  return problems;
}

function firstHop(route, rule, observed) {
  const first = observed.hops[0];
  const notes = [];
  if (!sameDestination(route.target, first.target)) notes.push(result('wrong-start'));
  if (rule?.enabled && first.method !== rule.method) notes.push(result('wrong-start-method'));
  return notes;
}

export function judge(authority, route, rule, observed) {
  const findings = firstHop(route, rule, observed).map(item => ({ ...item, hop: 0 }));
  for (const [index, hop] of observed.hops.entries()) {
    if (hop.state !== 'transmitted') continue;
    const issues = transmittedHop(authority, route, rule, hop);
    for (const issue of issues) findings.push({ ...issue, hop: index });
    if (hop.response.result === 'accepted') {
      const missing = route.mandatory.filter(field => !hop.fields.includes(field));
      if (missing.length) findings.push({ ...result('missing-required-field', missing), hop: index });
    }
  }
  const terminal = terminalState(observed.hops);
  if (findings.length) return { outcome: 'violation', terminal, findings };
  // A clean single request, or a clean retry chain whose final re-attempt is
  // accepted at the registered destination, both count as confirmed delivery.
  const chain = retryChain(observed.hops);
  const confirmedSingle = terminal === 'accepted' && observed.hops.length === 1;
  const confirmedRetry = chain !== null && terminal === 'accepted' &&
    observed.hops.at(-1).state === 'transmitted';
  if (confirmedSingle || confirmedRetry) return { outcome: 'confirmed', terminal, findings };
  return { outcome: 'unconfirmed', terminal, findings, exposed: hasTransmission(observed.hops) };
}
