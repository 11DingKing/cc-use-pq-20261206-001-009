import { createPublicKey } from 'node:crypto';
import { destination, destinationKey } from './endpoint.js';
import { bounded, bytes, check, compare, digest, distinct, hex, id, names, one, required, shape, time } from './format.js';

export const CLASSES = ['public', 'case', 'restricted'];
export const SCENARIOS = ['routine', 'retry', 'large'];

export function signingKey(encoded) {
  const keyBytes = bytes(encoded, 44, 'collector public key');
  let key;
  try {
    key = createPublicKey({ key: keyBytes, type: 'spki', format: 'der' });
  } catch {
    check(false, 'key', 'Collector key is invalid');
  }
  check(key.asymmetricKeyType === 'ed25519' && key.export({ type: 'spki', format: 'der' }).equals(keyBytes),
    'key', 'Collector must use canonical Ed25519');
  return key;
}

function route(raw, classes) {
  shape(raw, ['id', 'sender', 'recipient', 'target', 'pin', 'classes', 'mandatory', 'scenarios'], 'authorized route');
  const record = {
    id: id(raw.id, 'route'), sender: id(raw.sender, 'sender'), recipient: id(raw.recipient, 'recipient'),
    target: destination(raw.target), pin: hex(raw.pin, 'certificate fingerprint'),
    classes: required(names(raw.classes, 3, 'authorized classes'), 'authorized classes'),
    mandatory: names(raw.mandatory, 64, 'required fields'),
    scenarios: required(names(raw.scenarios, 3, 'required scenarios'), 'required scenarios'),
  };
  check(record.sender !== record.recipient, 'route', 'Sender and recipient must differ');
  for (const item of record.classes) one(item, CLASSES, 'authorized class');
  for (const item of record.scenarios) one(item, SCENARIOS, 'scenario');
  for (const field of record.mandatory) {
    check(classes.has(field) && record.classes.includes(classes.get(field)), 'route-field', 'Required field exceeds authorization');
  }
  return record;
}

function collector(raw, routes) {
  shape(raw, ['id', 'key', 'routes', 'from', 'until'], 'collector');
  const record = {
    id: id(raw.id, 'collector'), key: raw.key,
    routes: required(names(raw.routes, 64, 'collector scope'), 'collector scope'),
    from: time(raw.from, 'collector start'), until: time(raw.until, 'collector expiry'),
  };
  check(record.from < record.until, 'collector-time', 'Collector interval must have positive duration');
  check(record.routes.every(name => routes.has(name)), 'collector-route', 'Collector has an unknown route');
  return { record, verification: signingKey(raw.key) };
}

export function registry(raw) {
  shape(raw, ['version', 'workspace', 'fields', 'routes', 'collectors'], 'registry');
  one(raw.version, [1], 'registry version');
  const fields = distinct(required(bounded(raw.fields, 96, 'field dictionary'), 'field dictionary').map(data => {
    shape(data, ['name', 'class'], 'field');
    return { name: id(data.name, 'field name'), class: one(data.class, CLASSES, 'field class') };
  }), entry => entry.name, 'fields').sort((a, b) => compare(a.name, b.name));
  const classes = new Map(fields.map(entry => [entry.name, entry.class]));
  const routes = distinct(required(bounded(raw.routes, 64, 'authorized routes'), 'authorized routes')
    .map(value => route(value, classes)), entry => entry.id, 'routes').sort((a, b) => compare(a.id, b.id));
  distinct(routes, entry => `${entry.sender}/${destinationKey(entry.target)}`, 'sender destinations');
  const routeMap = new Map(routes.map(entry => [entry.id, entry]));
  const collectors = distinct(required(bounded(raw.collectors, 64, 'collectors'), 'collectors')
    .map(value => collector(value, routeMap)), entry => entry.record.id, 'collectors');
  distinct(collectors, entry => entry.record.key, 'collector keys');
  const identities = new Map(collectors.map(entry => [entry.record.id, entry]));
  for (const name of routeMap.keys()) {
    check(collectors.some(entry => entry.record.routes.includes(name)), 'collector-route', 'A route lacks a collector');
  }
  const document = {
    version: 1, workspace: id(raw.workspace, 'workspace'), fields, routes,
    collectors: collectors.map(entry => entry.record).sort((a, b) => compare(a.id, b.id)),
  };
  return { document, digest: digest(document), classes, routes: routeMap, collectors: identities };
}
