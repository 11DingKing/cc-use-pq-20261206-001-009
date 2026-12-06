import { readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const base = fileURLToPath(new URL('../', import.meta.url));
const directories = ['lib', 'evidence', 'gate', 'ledger', 'operator'];
for (const folder of directories) {
  const entries = readdirSync(resolve(base, folder), { withFileTypes: true });
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith('.js')) continue;
    const input = resolve(base, folder, entry.name);
    const checked = spawnSync(process.execPath, ['--check', input], { stdio: 'inherit' });
    if (checked.error) throw checked.error;
    if (checked.status !== 0) process.exit(checked.status ?? 1);
  }
}
