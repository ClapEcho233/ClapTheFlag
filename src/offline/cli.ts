import { mkdir, mkdtemp } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { Evaluation } from '../evaluation.js';
import { inspectEvidence } from './inspect.js';
import { checks, evidencePath, runNote, scenarios } from './run.js';

async function main() {
  const [command, arg, ...rest] = process.argv.slice(2);
  if (command === 'report' && arg && !rest.length) {
    const store = new Evaluation(resolve(arg), { readOnly: true });
    try { return { reports: store.reports() }; } finally { store.close(); }
  }
  if (command === 'evidence' && arg && !rest.length) return { evidence: inspectEvidence(resolve(arg)) };
  const selected = arg ? [...scenarios, ...checks].filter(name => name === arg) : scenarios;
  if (command !== 'demo' || !selected.length || rest.length) throw new Error('Invalid demo options');
  await mkdir('data', { recursive: true });
  const database = resolve(join(await mkdtemp('data/offline-'), 'evaluation.sqlite'));
  console.error('Offline database', database);
  const evidence = selected.some(name => name === 'evidence') ? evidencePath(database) : undefined;
  if (evidence) console.error('Offline evidence', evidence);
  const reports = [];
  for (const scenario of selected) reports.push(await runNote(database, scenario));
  return { database, ...(evidence ? { evidence } : {}), reports };
}

try {
  console.log(JSON.stringify(await main(), null, 2));
} catch {
  console.error('离线验证失败。请检查参数、Node 版本和本机监听权限，并运行 npm run test:host。');
  process.exitCode = 1;
}
