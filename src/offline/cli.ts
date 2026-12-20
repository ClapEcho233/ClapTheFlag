import { mkdir, mkdtemp } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tracePath } from '../runtime/trace.js';
import { dirname, join, resolve } from 'node:path';
import { Batch, dashboard } from '../batch/index.js';
import { Evaluation } from '../evaluation.js';
import { parseOptions, resolveOptions } from '../preview.js';
import { runBatch } from './batch.js';
import { previewPilot, rehearsePilot } from './pilot.js';
import { inspectEvidence,inspectOfflineTrial } from './inspect.js';
import { checks, evidencePath, runNote, scenarios } from './run.js';

async function main() {
  const [command, arg, ...rest] = process.argv.slice(2);
  if (command === 'team') {
    if (rest.length>1 || arg && !['preview','rehearse'].includes(arg)) throw new Error('Invalid collaboration command');
    const { collaborationExample }=await import('./team.js');
    return collaborationExample(rest[0]??'handoff',arg==='rehearse'?newDatabase:undefined);
  }
  if (command === 'pilot') {
    if (rest.length > 1 || rest.length && !['1', '2'].includes(rest[0]!)) throw new Error('Invalid pilot size');
    const count = Number(rest[0] ?? '2');
    if (arg === undefined || arg === 'preview') return previewPilot(count);
    if (arg !== 'rehearse') throw new Error('Only synthetic rehearsals are enabled');
    const database = await newDatabase();
    return { database, ...await rehearsePilot(database, count) };
  }
  if (command === 'report' && arg && !rest.length) {
    const store = new Evaluation(resolve(arg), { readOnly: true });
    try { return { reports: store.reports() }; } finally { store.close(); }
  }
  if (command==='evidence' && arg==='inspect' && rest.length===2)return inspectOfflineTrial(resolve(rest[0]!),rest[1]!);
  if (command === 'evidence' && arg && !rest.length) return { evidence: inspectEvidence(resolve(arg)) };
  if (command === 'dashboard' && arg && rest.length <= 1) {
    const batch = new Batch(resolve(arg), { readOnly: true });
    try {
      const plans = batch.plans();
      const planId = rest[0] ?? (plans.length === 1 ? plans[0] : undefined);
      if (!planId) throw new Error('Specify one plan');
      return dashboard(batch.report(planId));
    } finally { batch.close(); }
  }
  if (command === 'batch' && arg === 'report' && rest.length === 1) {
    const batch = new Batch(resolve(rest[0]!), { readOnly: true });
    try { return batch.plans().map(id => ({ planId: id, report: batch.report(id) })); }
    finally { batch.close(); }
  }
  const selected = arg ? [...scenarios, ...checks].filter(name => name === arg) : scenarios;
  if (command === 'batch' ? rest.length || !!arg && arg !== 'shared' : command !== 'demo' || !selected.length || rest.length > 1) {
    throw new Error('Invalid options');
  }
  if (command === 'batch') {
    const database = await newDatabase();
    return { database, ...await runBatch(database, arg === 'shared') };
  }
  const config = parseOptions(JSON.parse(rest[0] ?? '{}'));
  const resolved = resolveOptions(config);
  if (resolved.conflicts.length || resolved.references || resolved.questions || resolved.commander || resolved.dashboard) {
    console.error('配置冲突或所选入口需要独立授权。请用 npm run preview 核对。');
    process.exitCode = 1;
    return;
  }
  const database = await newDatabase();
  const reports = [];
  for (const scenario of selected) reports.push(await runNote(database, scenario, { config }));
  const traces = reports.flatMap(r => r.blind ? [] : [tracePath(dirname(database),r.trialId)]).filter(existsSync);
  return { database, evidence: evidencePath(database), traces, reports };
}

async function newDatabase() {
  await mkdir('data', { recursive: true });
  return resolve(join(await mkdtemp('data/offline-'), 'evaluation.sqlite'));
}

try {
  const output = await main();
  if (output !== undefined) console.log(typeof output === 'string' ? output : JSON.stringify(output, null, 2));
} catch {
  console.error('离线运行失败。请核对命令参数、数据库、Node 版本和隔离条件。');
  process.exitCode = 1;
}
