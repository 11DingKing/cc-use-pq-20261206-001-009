import assert from 'node:assert/strict';
import test from 'node:test';
import { generateKeyPairSync } from 'node:crypto';
import { trace } from '../evidence/trace.js';
import { signBatch, verifyArrival, verifyBatch } from '../evidence/signed.js';
import { origin } from '../lib/endpoint.js';
import { registry } from '../lib/register.js';
import { policy } from '../lib/policy.js';
import { judge, staticFindings } from '../gate/authorize.js';
import { sample, PRIMARY, SECONDARY, START } from './harness.js';

test('canonical registries and rules have stable normalized digests', () => {
  const data = sample();
  const changed = structuredClone(data.directory);
  changed.routes.reverse();
  changed.collectors.reverse();
  changed.fields.reverse();
  changed.routes.find(item => item.id === PRIMARY).scenarios.reverse();
  const original = registry(data.directory);
  const copy = registry(changed);
  assert.equal(original.digest, copy.digest);
  assert.deepEqual(original.document, copy.document);
  const initial = policy(data.baseline, original);
  const reordered = { ...data.baseline, rules: data.baseline.rules.toReversed() };
  assert.equal(policy(reordered, copy).digest, initial.digest);
  changed.routes.find(item => item.id === PRIMARY).pin = 'c'.repeat(64);
  assert.notEqual(registry(changed).digest, original.digest);
});

test('directory prevents duplicate destinations and unauthorized mandatory fields', () => {
  const data = sample();
  const overreach = structuredClone(data.directory);
  overreach.routes[0].mandatory.push('private-contact');
  assert.throws(() => registry(overreach), { code: 'route-field' });
  const duplicated = structuredClone(data.directory);
  duplicated.routes[1].target = duplicated.routes[0].target;
  assert.throws(() => registry(duplicated), { code: 'duplicate' });
  const withoutObserver = structuredClone(data.directory);
  withoutObserver.collectors[0].routes = [SECONDARY];
  assert.throws(() => registry(withoutObserver), { code: 'collector-route' });
  const sameKey = structuredClone(data.directory);
  sameKey.collectors[1].key = sameKey.collectors[0].key;
  assert.throws(() => registry(sameKey), { code: 'duplicate' });
  const otherKey = generateKeyPairSync('x25519').publicKey.export({ format: 'der', type: 'spki' }).toString('base64url');
  sameKey.collectors[1].key = otherKey;
  assert.throws(() => registry(sameKey), { code: 'key' });
});

test('origins are explicitly confined to synthetic canonical hostnames', () => {
  assert.equal(origin('https://department-a.test:8443'), 'https://department-a.test:8443');
  for (const name of ['https://dept.test:443', 'https://Dept.test', 'https://dept.test/', 'http://dept.test',
    'https://dept.test/path', 'https://dept.test?param', 'https://other.invalid', 'https://-dept.test']) {
    assert.throws(() => origin(name), { code: 'origin' });
  }
  const data = sample();
  const malformed = structuredClone(data.directory);
  malformed.routes[0].target.path = '/review//item';
  assert.throws(() => registry(malformed), { code: 'path' });
});

test('observations verify signing identity, context, and capture time', () => {
  const data = sample();
  const entry = data.item('first', PRIMARY, 'routine', START + 5);
  const packet = data.packet('first-batch', data.baseline, START + 7, [entry]);
  const original = verifyBatch(packet, data.auth);
  assert.equal(original.body.exchanges[0].id, 'first');
  assert.throws(() => verifyArrival(original, START + 6), { code: 'future-batch' });
  verifyArrival(original, START + 7);
  const changed = structuredClone(packet);
  changed.body.exchanges[0].hops[0].fields.push('private-contact');
  assert.throws(() => verifyBatch(changed, data.auth), { code: 'signature' });
  const scoped = data.packet('out-of-scope', data.baseline, START + 8, [entry], 1);
  assert.throws(() => verifyBatch(scoped, data.auth), { code: 'collector-scope' });
  const early = data.packet('unfinished', data.baseline, START + 5, [entry]);
  assert.throws(() => verifyBatch(early, data.auth), { code: 'capture-time' });
  const expired = data.packet('past-collector', data.baseline, START + 100_000, [entry]);
  assert.throws(() => verifyBatch(expired, data.auth), { code: 'collector-time' });
  const alternate = structuredClone(data.directory);
  alternate.workspace = 'another-case';
  assert.throws(() => verifyBatch(packet, registry(alternate)), { code: 'registry-binding' });
});

test('signing interface rejects wrong key type and accidental payload values', () => {
  const data = sample();
  const entry = data.item('first', PRIMARY, 'routine', START);
  const original = data.packet('one', data.baseline, START + 2, [entry]);
  assert.throws(() => signBatch(original.body, generateKeyPairSync('x25519').privateKey), { code: 'key' });
  const privateData = structuredClone(entry);
  privateData.hops[0].values = { 'private-contact': 'fictional' };
  assert.throws(() => data.packet('invalid', data.baseline, START + 2, [privateData]), { code: 'shape' });
  const duplicate = structuredClone(entry);
  duplicate.hops[0].fields.push('case-token');
  assert.throws(() => data.packet('invalid', data.baseline, START + 2, [duplicate]), { code: 'duplicate' });
  const fakeCertificate = structuredClone(entry);
  fakeCertificate.hops[0].tls.pin = 'not-a-sha256';
  assert.throws(() => data.packet('invalid', data.baseline, START + 2, [fakeCertificate]), { code: 'digest' });
});

test('continuity ties redirects to the next actual hop and preserves terminal states', () => {
  const data = sample();
  const entry = data.item('redirection', PRIMARY, 'retry', START);
  const target = data.routes[1].target;
  entry.hops[0].response = { result: 'redirect', next: target };
  entry.hops.push({ ...data.item('blocked', SECONDARY, 'retry', START).hops[0],
    state: 'policy-blocked', response: null, fields: [], tls: null, elapsedMs: 5 });
  assert.equal(trace(entry.hops).length, 2);
  const wrong = structuredClone(entry.hops);
  wrong[1].target = data.routes[0].target;
  assert.throws(() => trace(wrong), { code: 'trace-continuity' });
  const retro = structuredClone(entry.hops);
  retro[1].elapsedMs = 0;
  assert.throws(() => trace(retro), { code: 'trace-time' });
  const inconsistent = structuredClone(entry.hops);
  inconsistent[1].fields = ['case-token'];
  assert.throws(() => trace(inconsistent), { code: 'hop-state' });
  const missingTls = structuredClone(entry.hops);
  missingTls[0].tls = null;
  assert.throws(() => trace(missingTls), { code: 'hop-state' });
});

test('judge distinguishes safe refusal after a redirect from actual unauthorized transmission', () => {
  const data = sample();
  const current = policy(data.baseline, data.auth).rules.get(PRIMARY);
  const route = data.auth.routes.get(PRIMARY);
  const entry = data.item('redirect', PRIMARY, 'retry', START);
  entry.hops[0].response = { result: 'redirect', next: data.routes[1].target };
  const next = data.item('resend', SECONDARY, 'routine', START).hops[0];
  entry.hops.push({ ...next, state: 'policy-blocked', response: null, tls: null, fields: [], elapsedMs: 2 });
  const refused = judge(data.auth, route, current, entry);
  assert.equal(refused.outcome, 'unconfirmed');
  assert.equal(refused.terminal, 'policy-blocked');
  assert.equal(refused.exposed, true);
  entry.hops[1] = { ...next, fields: ['case-token'], elapsedMs: 2 };
  const leaked = judge(data.auth, route, current, entry);
  assert.equal(leaked.outcome, 'violation');
  assert.deepEqual(leaked.findings.map(item => [item.code, item.hop]), [['unexpected-destination', 1], ['unapproved-peer', 1]]);
});

test('static findings and observed violations identify different facts', () => {
  const data = sample();
  const target = data.auth.routes.get(PRIMARY);
  const proposed = data.candidate('with-problems', [PRIMARY, {
    minTls: '1.2', mutual: false, pin: 'c'.repeat(64), fields: ['private-contact', 'undeclared'],
  }]);
  const compiled = policy(proposed, data.auth).rules.get(PRIMARY);
  assert.deepEqual(staticFindings(data.auth, target, compiled).map(item => item.code),
    ['configured-peer', 'configured-tls', 'configured-client-auth', 'configured-fields', 'configured-required-fields']);
  const sent = data.item('result', PRIMARY, 'retry', START, { fields: ['private-contact'] });
  sent.hops[0].tls.clientVerified = false;
  const report = judge(data.auth, target, compiled, sent);
  assert.deepEqual(report.findings.map(item => item.code),
    ['unapproved-channel', 'unauthorized-field', 'missing-required-field']);
  assert.deepEqual(report.findings[1].details, ['private-contact']);
});
