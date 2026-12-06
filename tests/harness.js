import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sample, START, PRIMARY, SECONDARY, TERTIARY } from '../operator/example.js';
import { initialize, workspace } from '../operator/workspace.js';

export { sample, START, PRIMARY, SECONDARY, TERTIARY };

export function work(t) {
  const model = sample();
  const root = mkdtempSync(join(tmpdir(), 'case-transfer-test-'));
  const path = join(root, 'audit.db');
  let at = START;
  const clock = () => at;
  const identity = initialize(path, model.directory, model.baseline, clock);
  let api = workspace(path, clock);
  t.after(() => {
    if (api) api.close();
    rmSync(root, { recursive: true, force: true });
  });
  return {
    model, root, path, identity, clock,
    get api() { return api; },
    step(ms = 20) { at += ms; return at; },
    clockAt(ms) { at = ms; },
    restart() {
      api?.close();
      api = workspace(path, clock);
      return api;
    },
    suspend() { api?.close(); api = null; },
    cases(prefix) {
      return [
        model.item(prefix + '-main', PRIMARY, 'routine', at - 6),
        model.item(prefix + '-retry', PRIMARY, 'retry', at - 4),
        model.item(prefix + '-other', SECONDARY, 'routine', at - 2),
      ];
    },
    window(from = START) { return { from, through: at }; },
    stage(name = 'candidate', ...changes) {
      const document = model.candidate(name, ...changes);
      const result = api.stage(document);
      return { ...result, document };
    },
  };
}

export function findRoute(report, id = PRIMARY) {
  return report.routes.find(route => route.route === id);
}

export function findCase(route, name) {
  return route.scenarios.find(series => series.name === name);
}

export function cleanReview(test) {
  const { api, model } = test;
  const staged = test.stage('candidate', [PRIMARY, { fields: ['case-token', 'document-type'] }]);
  test.step();
  const signed = model.packet('candidate-run', staged.document, test.clock(), test.cases('candidate'));
  const evidence = api.import(signed);
  return { staged, signed, evidence, result: api.review(test.window()) };
}
