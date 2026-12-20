import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';

// Select only tests that still have a source file. Never run stale builds.
const kind = process.argv[2];
if (!['test', 'integration'].includes(kind)) throw new Error('Unknown test set');
const files = readdirSync('test').filter(file => file.endsWith('.' + kind + '.ts')).sort()
  .map(file => 'dist/test/' + file.slice(0, -3) + '.js');
if (!files.length) throw new Error('Empty test set');
const result = spawnSync(process.execPath, ['--test', '--test-concurrency=2', ...files], { stdio: 'inherit' });
process.exitCode = result.status ?? 1;
