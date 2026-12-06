import { check, compare, one, shape } from './format.js';

export const TLS = ['1.2', '1.3'];
export const METHODS = ['POST', 'PUT'];

export function origin(raw) {
  check(typeof raw === 'string' && /^https:\/\/[a-z][a-z0-9.-]{0,180}\.test(?::[1-9][0-9]{0,4})?$/u.test(raw),
    'origin', 'Use a canonical HTTPS origin under the reserved .test suffix');
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    check(false, 'origin', 'Origin is not a valid URL');
  }
  check(parsed.origin === raw && parsed.hostname.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label)),
    'origin', 'Origin is not canonical');
  return raw;
}

export function path(raw) {
  check(typeof raw === 'string' && raw.length <= 240 && /^\/(?:[a-z0-9-]+(?:\/[a-z0-9-]+)*)?$/u.test(raw),
    'path', 'Use a canonical resource path');
  return raw;
}

export function destination(raw) {
  shape(raw, ['origin', 'path'], 'destination');
  return { origin: origin(raw.origin), path: path(raw.path) };
}

export function sameDestination(left, right) {
  return left.origin === right.origin && left.path === right.path;
}

export function tlsVersion(value) {
  return one(value, TLS, 'TLS version');
}

export function minimumTls(actual, required) {
  return compare(actual, required) >= 0;
}

export function destinationKey(value) {
  return value.origin + value.path;
}
