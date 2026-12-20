import { receptionSummary } from './protocol.js';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { runBlack } from './check.js';
import { maintainRetention } from './freeze.js';
import { blackDir, freezeBlack, catalogBlack, selectBlack } from './blackbox.js';

async function main() {
  const [op,id,approval,...extra] = process.argv.slice(2);
  if (op === 'freeze' && id === undefined) return freezeBlack();
  if (op === 'purge-expired' && id === undefined) {
    maintainRetention(blackDir());
    return { checked:true };
  }
  if (!id || !/^[a-f0-9]{64}$/.test(id) || extra.length) throw new Error('Invalid freeze');
  if (op === 'catalog' && !approval) return catalogBlack(id);
  if (op === 'select' && approval) return selectBlack(id,approval);
  if (op !== 'run' || !approval || !/^[a-f0-9]{64}$/.test(approval) || process.stdin.isTTY)
    throw new Error('Invalid authorization');
  const input = createInterface({input:process.stdin,terminal:false});
  const controller = new AbortController();
  const cancel = () => { controller.abort(); input.close(); };
  process.once('SIGTERM', cancel);
  process.once('SIGINT', cancel);
  try {
    for await (const key of input) {
      input.close();
      if (!key || /\s/.test(key)) throw new Error('Invalid credential');
      const start = Date.now();
      const r = await runBlack(id,approval,key,controller.signal);
      const report = { ...r.experiment!, elapsedMs:Date.now()-start, trialId:r.trialId, model:r.model,
        outcome:r.outcome, reason:r.reason, cleanup:r.cleanup, protocolOk:r.protocolOk,
        candidateAccepted:r.candidateAccepted, rounds:r.rounds, rooms:r.rooms, requests:r.requests,
        currency:r.currency, capMicros:r.capMicros, pending:r.pending, heldMicros:r.heldMicros,
        multiplier:r.multiplier, rateSource:r.rateSource, billedAmount:null, billing:r.billing, memory:r.memory,
        tools:r.tools, responses:r.observations.map(receptionSummary) };
      const json=JSON.stringify(report,null,2);
      if (json.includes(key)) throw new Error('Rejected report');
      writeFileSync(join(blackDir(),'report.json'),json+'\n',{flag:'wx',mode:0o600});
      return {id,trialId:r.trialId,rounds:r.rounds,outcome:r.outcome,reason:r.reason,knownMicros:report.knownMicros,
        pending:r.pending,heldMicros:r.heldMicros,cleanup:r.cleanup};
    }
    throw new Error('No credential');
  } finally {
    input.close();
    process.off('SIGINT',cancel);
    process.off('SIGTERM',cancel);
  }
}
try { console.log(JSON.stringify(await main())); }
catch {
  console.error('黑盒接续试验已停止。请按冻结、领取、计量及清理记录复核，不自动重放。');
  process.exitCode=1;
}
