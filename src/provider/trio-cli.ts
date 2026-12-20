import { receptionSummary } from './protocol.js';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { runTrioCase } from './check.js';
import { maintainRetention } from './freeze.js';
import { authorizeTrio, catalogTrio, freezeTrio, publicRoot, selectTrio, trioDir, trioMicros } from './trio.js';

const dir = trioDir(publicRoot);
async function main() {
  const [op, id, ...args] = process.argv.slice(2);
  if (op === 'freeze' && id === undefined) return freezeTrio();
  if (op === 'purge-expired' && id === undefined) {
    maintainRetention(dir);
    return { checked: true };
  }
  if (!id || !/^[a-f0-9]{64}$/.test(id)) throw new Error('Invalid ID');
  if (op === 'refreeze-unselected' && !args.length) return freezeTrio(undefined, id);
  if (op === 'catalog' && !args.length) return (await catalogTrio(id)).map(
    ({ id, split, category, event, points, asset, bytes, prompt }) =>
      [id, split, category, event, points, asset, bytes, prompt.slice(0, 360)]);
  if (op === 'select' && args.length === 3) return selectTrio(id, args);
  const roster = args[0];
  if (op !== 'run' || !roster || !/^[a-f0-9]{64}$/.test(roster) || args.length !== 1 || process.stdin.isTTY)
    throw new Error('Unapproved run');
  const controller = new AbortController();
  const input = createInterface({ input: process.stdin, terminal: false });
  const cancel = () => { controller.abort(); input.close(); };
  process.once('SIGTERM', cancel);
  process.once('SIGINT', cancel);
  try {
    // Attach the reader before any asynchronous preflight: a pipe can already be at EOF.
    for await (const key of input) {
      input.close();
      if (!key || /\s/.test(key)) throw new Error('Invalid credential');
      for (const slot of [1, 2, 3]) await authorizeTrio(id, roster, slot);
      controller.signal.throwIfAborted();
      mkdirSync(join(dir, 'run-claimed'), { mode: 0o700 });
      let occupied = 0;
      for (const slot of [1, 2, 3]) {
        controller.signal.throwIfAborted();
        if (occupied + 500000 > trioMicros) throw new Error('Budget');
        const start = Date.now();
        const r = await runTrioCase(id, roster, slot, key, controller.signal);
        const info = r.experiment!;
        const report = { ...info, slot, elapsedMs: Date.now() - start, trialId: r.trialId, model: r.model,
          outcome: r.outcome, reason: r.reason, cleanup: r.cleanup, protocolOk: r.protocolOk,
          candidateAccepted: r.candidateAccepted, rounds: r.rounds, rooms: r.rooms, requests: r.requests,
          currency: r.currency, capMicros: r.capMicros, pending: r.pending, heldMicros: r.heldMicros,
          multiplier: r.multiplier, rateSource: r.rateSource, billedAmount: null, billing: r.billing, memory: r.memory,
          tools: r.tools, responses: r.observations.map(receptionSummary) };
        const json = JSON.stringify(report, null, 2);
        if (json.includes(key)) throw new Error('Report rejected');
        writeFileSync(join(dir, slot + '.report.json'), json + '\n', { flag: 'wx', mode: 0o600 });
        const total = info.knownMicros + r.heldMicros;
        if (!Number.isSafeInteger(total) || total < 0 || total > r.capMicros || r.cleanup !== 'released' ||
            (r.pending && !r.heldMicros)) throw new Error('Accounting or cleanup');
        occupied += total;
        console.log(JSON.stringify({ slot, completed: true, occupiedMicros: occupied }));
      }
      return { id, roster, occupiedMicros: occupied, trioMicros, billedAmount: null };
    }
    throw new Error('No credential');
  } finally {
    input.close();
    process.off('SIGTERM', cancel);
    process.off('SIGINT', cancel);
  }
}
try { console.log(JSON.stringify(await main())); }
catch {
  console.error('公开三题实验已停止。请核对冻结、题族、计量及回收状态，不自动重放。');
  process.exitCode = 1;
}
