import { createHash } from 'node:crypto';

export class InputError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function check(condition, code, message) {
  if (!condition) throw new InputError(code, message);
}

export function shape(value, fields, label) {
  check(value && typeof value === 'object' && !Array.isArray(value), 'object', `${label} must be an object`);
  check(Object.keys(value).length === fields.length && fields.every(key => Object.hasOwn(value, key)),
    'shape', `${label} fields are invalid`);
  return value;
}

export function id(value, label) {
  check(typeof value === 'string' && /^[a-z][a-z0-9-]{0,47}$/u.test(value), 'id', `${label} is not an identifier`);
  return value;
}

export function one(value, allowed, label) {
  check(allowed.includes(value), 'choice', `${label} is not supported`);
  return value;
}

export function number(value, min, max, label) {
  check(Number.isSafeInteger(value) && value >= min && value <= max, 'number', `${label} is out of range`);
  return value;
}

export function time(value, label) {
  return number(value, 0, 8_640_000_000_000_000, label);
}

export function bounded(value, max, label) {
  check(Array.isArray(value) && value.length <= max, 'array', `${label} is not a bounded array`);
  return value;
}

export function compare(a, b) {
  return a === b ? 0 : a < b ? -1 : 1;
}

export function distinct(array, key, label) {
  check(new Set(array.map(key)).size === array.length, 'duplicate', `${label} contains duplicates`);
  return array;
}

export function names(raw, max, label) {
  return distinct(bounded(raw, max, label).map(value => id(value, label)), value => value, label).sort(compare);
}

export function boolean(value, label) {
  check(typeof value === 'boolean', 'boolean', `${label} requires a boolean`);
  return value;
}

export function hex(value, label) {
  check(typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value), 'digest', `${label} requires SHA-256`);
  return value;
}

export function bytes(value, length, label) {
  check(typeof value === 'string' && value.length === Math.ceil(length * 4 / 3) && /^[A-Za-z0-9_-]+$/u.test(value),
    'encoding', `${label} must use canonical base64url`);
  const data = Buffer.from(value, 'base64url');
  check(data.length === length && data.toString('base64url') === value, 'encoding', `${label} has an invalid encoding`);
  return data;
}

export function stable(value) {
  if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
  if (value && typeof value === 'object') {
    const members = Object.keys(value).sort(compare).map(key => `${JSON.stringify(key)}:${stable(value[key])}`);
    return `{${members.join(',')}}`;
  }
  return JSON.stringify(value);
}

export function digest(value) {
  return createHash('sha256').update(stable(value)).digest('hex');
}

export function parse(value, label, limit = 2_000_000) {
  check(typeof value === 'string' && Buffer.byteLength(value) <= limit, 'size', `${label} is too large`);
  try {
    return JSON.parse(value);
  } catch {
    throw new InputError('json', `${label} is not valid JSON`);
  }
}

export function required(array, label) {
  check(array.length > 0, 'required', `${label} requires at least one entry`);
  return array;
}
