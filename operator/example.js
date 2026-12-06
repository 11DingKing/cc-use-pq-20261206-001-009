import { generateKeyPairSync } from 'node:crypto';
import { registry } from '../lib/register.js';
import { policy } from '../lib/policy.js';
import { signBatch } from '../evidence/signed.js';

export const START = 1_800_000_000_000;
export const PRIMARY = 'heritage-case';
export const SECONDARY = 'accessibility-case';

export function sample(epoch = START) {
  const pick = generateKeyPairSync('ed25519');
  const other = generateKeyPairSync('ed25519');
  const routes = [
    { id: PRIMARY, sender: 'coordinator', recipient: 'heritage-desk',
      target: { origin: 'https://heritage.test', path: '/review' }, pin: 'a'.repeat(64),
      classes: ['public', 'case'], mandatory: ['case-token'], scenarios: ['routine', 'retry'] },
    { id: SECONDARY, sender: 'coordinator', recipient: 'accessibility-desk',
      target: { origin: 'https://accessibility.test', path: '/notice' }, pin: 'b'.repeat(64),
      classes: ['public'], mandatory: ['document-type'], scenarios: ['routine'] },
  ];
  const identity = ({ publicKey }, id, scope) => ({
    id, routes: scope, from: epoch - 1000, until: epoch + 100_000,
    key: publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'),
  });
  const directory = {
    version: 1, workspace: 'fictional-cooperation',
    fields: [{ name: 'case-token', class: 'case' }, { name: 'document-type', class: 'public' },
      { name: 'private-contact', class: 'restricted' }],
    routes,
    collectors: [identity(pick, 'review-station', [PRIMARY, SECONDARY]), identity(other, 'second-station', [SECONDARY])],
  };
  const auth = registry(directory);
  const baseline = { version: 1, id: 'initial', rules: routes.map(route => ({
    route: route.id, target: route.target, pin: route.pin, method: 'POST', minTls: '1.3', mutual: true,
    fields: route.mandatory, enabled: true,
  })) };
  return {
    directory, auth, baseline, routes,
    candidate(id, ...changes) {
      const record = structuredClone(baseline);
      record.id = id;
      for (const [name, overrides] of changes) {
        Object.assign(record.rules.find(item => item.route === name), overrides);
      }
      return record;
    },
    item(id, routeId, scenario, at, overrides = {}) {
      const route = routes.find(item => item.id === routeId);
      return { id, route: routeId, scenario, capturedAt: at,
        hops: [{ target: route.target, method: 'POST', elapsedMs: 1, state: 'transmitted',
          tls: { version: '1.3', pin: route.pin, peerVerified: true, clientVerified: true },
          fields: route.mandatory, response: { result: 'accepted', next: null }, ...overrides }],
      };
    },
    packet(id, settings, issuedAt, exchanges, index = 0) {
      return signBatch({
        version: 1, id, registry: auth.digest, collector: index === 0 ? 'review-station' : 'second-station',
        policy: typeof settings === 'string' ? settings : policy(settings, auth).digest, issuedAt, exchanges,
      }, (index === 0 ? pick : other).privateKey);
    },
  };
}
