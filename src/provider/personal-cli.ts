import { receptionSummary } from './protocol.js';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { runPersonal } from './check.js';
import { maintainRetention } from './freeze.js';
import { freezePersonal, pairMicros, personalRoot, previewPersonal } from './personal.js';
import { exercises } from './synthetic-fixtures.js';

async function main() {
  const [op, id, ...extra] = process.argv.slice(2);
  if (op === 'freeze' && id === undefined) {
    const frozen = await freezePersonal();
    return previewPersonal(frozen.id);
  }
  if (!id || !/^[a-f0-9]{64}$/.test(id) || extra.length) throw new Error('Invalid command');
  if (op === 'preview') return previewPersonal(id);
  if (op === 'purge-expired') {
    maintainRetention(personalRoot);
    return { expiredChecked: true };
  }
  if (op !== 'run' || process.stdin.isTTY) throw new Error('Use a pipe');
  const controller = new AbortController();
  const input = createInterface({ input: process.stdin, terminal: false });
  const cancel = () => { controller.abort(); input.close(); };
  process.once('SIGTERM', cancel);
  process.once('SIGINT', cancel);
  try {
    const plan = await previewPersonal(id);
    for await (const key of input) {
      input.close();
      if (!key || /\s/.test(key)) throw new Error('Invalid credential');
      let occupied = 0;
      for (const kind of exercises) {
        controller.signal.throwIfAborted();
        const p = plan.cases.find(c => c.kind === kind)!;
        if (occupied + p.capMicros > pairMicros) throw new Error('Insufficient budget');
        const start = Date.now();
        const r = await runPersonal(id, kind, key, controller.signal);
        const info = r.experiment!;
        const report = {
          ...info, elapsedMs: Date.now() - start, trialId: r.trialId, model: r.model, network: r.network,
          outcome: r.outcome, reason: r.reason, cleanup: r.cleanup, protocolOk: r.protocolOk,
          candidateAccepted: r.candidateAccepted, rounds: r.rounds, rooms: r.rooms, requests: r.requests,
          currency: r.currency, capMicros: r.capMicros, pending: r.pending, heldMicros: r.heldMicros,
          multiplier: r.multiplier, rateSource: r.rateSource, billedAmount: r.billedAmount,
          billing: r.billing, memory: r.memory,
          modelTools: r.tools!.filter(row => !p.recovery || row.epoch > 1),
          responses: r.observations.map(receptionSummary),
        };
        const json = JSON.stringify(report, null, 2);
        if (json.includes(key)) throw new Error('Report rejected');
        writeFileSync(join(personalRoot, kind + '.report.json'), json + '\n', { flag: 'wx', mode: 0o600 });
        console.log(JSON.stringify({ kind, trialId: r.trialId, outcome: r.outcome, reason: r.reason, rounds: r.rounds,
          knownMicros: info.knownMicros, pending: r.pending, heldMicros: r.heldMicros, cleanup: r.cleanup }));
        const total = info.knownMicros + r.heldMicros;
        if (!Number.isSafeInteger(total) || total < 0 || total > p.capMicros || r.cleanup !== 'released' ||
            (r.pending && !r.heldMicros)) throw new Error('Check accounting or cleanup');
        occupied += total;
      }
      return { id, occupiedMicros: occupied, pairMicros, billedAmount: null };
    }
    throw new Error('No credential');
  } finally {
    input.close();
    process.off('SIGTERM', cancel);
    process.off('SIGINT', cancel);
  }
}
// Never serialize transport errors or untrusted provider bodies.
try { console.log(JSON.stringify(await main(), null, 2)); }
catch {
  console.error('个人合成实验已停止。请核对冻结、领取、计量及回收记录，不自动重放。');
  process.exitCode = 1;
}
