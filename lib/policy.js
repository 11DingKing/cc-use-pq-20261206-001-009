import { destination, METHODS, tlsVersion } from './endpoint.js';
import { bounded, boolean, check, compare, digest, distinct, hex, id, names, one, shape } from './format.js';

function rule(raw, auth) {
  shape(raw, ['route', 'target', 'pin', 'method', 'minTls', 'mutual', 'fields', 'enabled'], 'dispatch rule');
  const route = id(raw.route, 'route');
  check(auth.routes.has(route), 'policy-route', 'Policy references an unknown route');
  return {
    route, target: destination(raw.target), pin: hex(raw.pin, 'configured certificate fingerprint'),
    method: one(raw.method, METHODS, 'method'), minTls: tlsVersion(raw.minTls), mutual: boolean(raw.mutual, 'mutual authentication'),
    fields: names(raw.fields, 96, 'outbound fields'), enabled: boolean(raw.enabled, 'route enabled'),
  };
}

export function policy(raw, authority) {
  shape(raw, ['version', 'id', 'rules'], 'dispatch policy');
  one(raw.version, [1], 'policy version');
  const rules = distinct(bounded(raw.rules, 64, 'dispatch rules').map(entry => rule(entry, authority)),
    entry => entry.route, 'policy routes').sort((a, b) => compare(a.route, b.route));
  const document = { version: 1, id: id(raw.id, 'policy'), rules };
  return { document, digest: digest(document), rules: new Map(rules.map(entry => [entry.route, entry])) };
}

export function ruleIdentity(rule) {
  return rule ? digest(['dispatch-rule-v1', rule]) : null;
}

export function policiesDiffer(active, candidate, auth) {
  return [...auth.routes.keys()].filter(name => ruleIdentity(active.rules.get(name)) !== ruleIdentity(candidate.rules.get(name)));
}
