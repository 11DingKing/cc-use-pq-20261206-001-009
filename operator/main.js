import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { verifyReviewPackage } from '../evidence/export.js';
import { check, InputError, parse, stable } from '../lib/format.js';
import { initialize, workspace } from './workspace.js';

const FILE_LIMIT = 24 * 1024 * 1024;

function readDocument(file, limit = FILE_LIMIT) {
  const fd = openSync(file, 'r');
  try {
    const info = fstatSync(fd);
    const { size } = info;
    check(info.isFile() && size <= limit, 'file-size', 'Use a regular document within the size limit');
    const buffer = Buffer.alloc(size + 1);
    let filled = 0;
    while (filled < buffer.length) {
      const next = readSync(fd, buffer, filled, buffer.length - filled, filled);
      if (!next) break;
      filled += next;
    }
    check(filled === size, 'file-changed', 'Document length changed during read');
    let decoded;
    try {
      decoded = new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, filled));
    } catch {
      throw new InputError('file-encoding', 'Document is not UTF-8');
    }
    return parse(decoded, 'input document', limit);
  } finally {
    closeSync(fd);
  }
}

function numeric(value, label) {
  check(/^(?:0|[1-9][0-9]{0,15})$/u.test(value) && Number.isSafeInteger(Number(value)), 'argument',
    `${label} must be a nonnegative safe integer`);
  return Number(value);
}

const operations = {
  status: { run: api => api.status() },
  preview: { run: api => api.preview() },
  explain: { required: ['review', 'route'], optional: ['scenario', 'after', 'limit'], run: (api, a) =>
    api.explain(a.review, a.route, a.scenario ?? null, numeric(a.after ?? '0', 'after'), numeric(a.limit ?? '32', 'limit')) },
  stage: { required: ['input'], run: (api, a) => api.stage(readDocument(a.input)) },
  import: { required: ['input'], run: (api, a) => api.import(readDocument(a.input, 2_000_000)) },
  review: { required: ['input'], run: (api, a) => api.review(readDocument(a.input)) },
  approve: { required: ['input'], run: (api, a) => api.approve(readDocument(a.input)) },
  report: { required: ['review'], run: (api, a) => api.report(a.review) },
  compare: { required: ['before', 'review', 'route'], run: (api, a) => api.compare(a.before, a.review, a.route) },
  export: { required: ['review'], run: (api, a) => api.export(a.review) },
  observations: { required: ['batch'], run: (api, a) => api.observations(a.batch) },
  journal: { optional: ['after', 'limit'], run: (api, a) =>
    api.timeline(numeric(a.after ?? '0', 'after'), numeric(a.limit ?? '32', 'limit')) },
  verify: { optional: ['head'], run: (api, a) => api.verifyJournal(a.head ?? null) },
  'open-remediation': { required: ['input'], run: (api, a) => api.openRemediation(readDocument(a.input)) },
  'close-remediation': { required: ['input'], run: (api, a) => api.requestClosure(readDocument(a.input)) },
  remediation: { required: ['id'], run: (api, a) => api.remediation(a.id) },
  remediations: { optional: ['candidate'], run: (api, a) => api.remediations(a.candidate ?? null) },
  readiness: { required: ['candidate'], run: (api, a) => api.readiness(a.candidate) },
};

function argumentsFor(rest, required, optional = []) {
  const fields = Object.fromEntries([...required, ...optional].map(key => [key, { type: 'string' }]));
  const { values } = parseArgs({ options: fields, args: rest, strict: true });
  for (const key of required) check(values[key], 'argument', `--${key} is required`);
  return values;
}

function help() {
  return `Usage: node operator/main.js <command> [options]\n` +
    '  init --db FILE --registry FILE --baseline FILE\n' +
    '  verify-package --input FILE --anchors FILE\n' +
    '  open-remediation --input FILE | close-remediation --input FILE\n' +
    '  remediation --id ID | remediations [--candidate DIGEST] | readiness --candidate DIGEST\n' +
    `  ${Object.keys(operations).join(', ')} use --db FILE\n`;
}

function action([command, ...rest]) {
  if (!command || command === '--help') return help();
  if (command === 'init') {
    const options = argumentsFor(rest, ['db', 'registry', 'baseline']);
    return initialize(options.db, readDocument(options.registry), readDocument(options.baseline));
  }
  if (command === 'verify-package') {
    const { input, anchors } = argumentsFor(rest, ['input', 'anchors']);
    return verifyReviewPackage(readDocument(input), readDocument(anchors));
  }
  check(Object.hasOwn(operations, command), 'command', 'Use --help for available commands');
  const operation = operations[command];
  const options = argumentsFor(rest, ['db', ...(operation.required ?? [])], operation.optional);
  const api = workspace(options.db);
  try {
    const result = operation.run(api, options);
    if (command === 'export') check(Buffer.byteLength(stable(result)) + 1 <= FILE_LIMIT,
      'export-size', 'Report package is too large for portable verification');
    return result;
  } finally {
    api.close();
  }
}

try {
  const result = action(process.argv.slice(2));
  process.stdout.write(typeof result === 'string' ? result : stable(result) + '\n');
} catch (error) {
  const code = typeof error.code === 'string' ? error.code : 'failure';
  const message = error instanceof InputError ? error.message : 'Local command or storage operation failed';
  process.stderr.write(stable({ code, message }) + '\n');
  process.exitCode = 1;
}
