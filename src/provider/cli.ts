import { studyOption, submissionOption } from './study.js';
import { outputOption } from './output-mode.js';
import { egressOption } from './egress.js';
import { createInterface } from 'node:readline';
import { resolve } from 'node:path';
import { Writable } from 'node:stream';
import { cleanupCommand, commandStatus, inspectCommand, replayCommand, revokeCommand } from './command.js';
import { runCheck } from './check.js';
import { micros } from '../runtime/policy.js';
import { freezePractice, previewCheck, environmentOption, teamOption } from './plan.js';

async function main() {
  const [operation, route, ...args] = process.argv.slice(2);
  if (route && !args.length && (operation==='status'||operation==='inspect'||operation==='cleanup'||operation==='revoke'))
    return {status:commandStatus,inspect:inspectCommand,cleanup:cleanupCommand,revoke:revokeCommand}[operation](resolve('data'),route);
  if (route !== 'raccoon' && route !== 'flash' && route !== 'luna' && route !== 'luna-responses' && route !== 'sol') throw new Error('Invalid route');
  const cap = (text:string) => route==='raccoon' && /^\d+$/.test(text) ? Number(text) :
    route!=='raccoon' ? micros(Number(text)) : NaN;
  const i=args.indexOf('--allow-compaction');
  const allowCompaction=i>=0;
  if (allowCompaction) args.splice(i,1);
  const team = teamOption(args);
  const environment = environmentOption(args);
  const egress=egressOption(args);
  const study = studyOption(args);
  const maxSubmissions = submissionOption(args);
  const structuredOutput = outputOption(args);
  if (operation === 'freeze' && args.length === 1 && /^\d+(?:\.\d{1,6})?$/.test(args[0]!)) {
    return freezePractice(resolve('data'), route, cap(args[0]!), structuredOutput, study, maxSubmissions, team,egress,allowCompaction,environment);
  }
  const approval = operation === 'run' ? args.shift() : undefined;
  if (args.length && (args.length !== 4 || !/^[a-f0-9]{64}$/.test(args[3]!) || args[0] !== '--public' || !/^\d+(?:\.\d{1,6})?$/.test(args[2]!))) {
    throw new Error('Invalid practice scope');
  }
  if ((allowCompaction || egress || team || environment || structuredOutput || study.length || maxSubmissions !== undefined) && !args.length) throw new Error('Requires public practice');
  const practice = args.length ? { ...environment, ...(allowCompaction && {allowCompaction}), ...(team && {team}), ...(egress && {egress}), study, ...(maxSubmissions !== undefined && {maxSubmissions}), structuredOutput, directory: args[1]!, policyId: args[3]!, capMicros: cap(args[2]!) } : undefined;
  const preview = await previewCheck(route, practice);
  if (operation === 'preview') return preview;
  if (operation !== 'run' || approval !== preview.approval) throw new Error('Preview required');
  const previous=replayCommand(resolve('data'),preview,true);
  if(previous) return previous;
  const input = createInterface({ input: process.stdin, terminal: !!process.stdin.isTTY,
    output: new Writable({ write(_chunk, _encoding, done) { done(); } }) });
  const controller = new AbortController();
  const cancel = () => { controller.abort(); input.close(); };
  input.once('SIGINT', cancel);
  process.once('SIGTERM', cancel);
  process.once('SIGINT', cancel);
  try {
    if (process.stdin.isTTY) console.error('请通过标准输入提供 ' + route + ' 的专属密钥（不回显）');
    for await (const key of input) {
      input.close();
      const result = await runCheck(resolve('data'), route, approval, key.trim(), controller.signal, practice);
      if (!result.ok) process.exitCode = 2;
      return result;
    }
    throw new Error('Missing input');
  } finally {
    input.close();
    process.off('SIGTERM', cancel);
    process.off('SIGINT', cancel);
  }
}
try { console.log(JSON.stringify(await main(), null, 2)); }
catch {
  console.error('检查未执行或未能确认。请核对模型、预览摘要、单次记录和标准输入。');
  process.exitCode = 1;
}
