import { createInterface } from 'node:readline';
import { maintainRetention } from './freeze.js';
import { authorizeStatusPair, freezeStatusPair, pairDir } from './status-pair.js';
import { runStatusPair } from './status-run.js';

async function main() {
  const args = process.argv.slice(2);
  const comparison = args[0]==='--drafts' ? 'drafts' : 'status';
  if (comparison==='drafts') args.shift();
  const [op,parent,id,...extra] = args;
  if (op==='purge-expired' && !parent) {
    maintainRetention(pairDir(undefined,comparison));
    return {checked:true};
  }
  if (!parent || !/^[a-f0-9]{64}$/.test(parent) || extra.length) throw new Error('Missing parent');
  if (op==='freeze' && !id) return freezeStatusPair(parent,undefined,comparison);
  if (!id || !/^[a-f0-9]{64}$/.test(id)) throw new Error('Missing comparison');
  if (op==='preview') return (await authorizeStatusPair(parent,id,undefined,comparison)).map(({kind,preview})=>({kind,preview}));
  if (op!=='run' || process.stdin.isTTY) throw new Error('Pipe required');
  const input = createInterface({input:process.stdin,terminal:false});
  const controller = new AbortController();
  const cancel = () => { controller.abort(); input.close(); };
  process.once('SIGTERM',cancel);
  process.once('SIGINT',cancel);
  try {
    for await (const key of input) {
      input.close();
      if (!key || /\s/.test(key)) throw new Error('Invalid credential');
      const report = await runStatusPair(parent,id,key,controller.signal,undefined,comparison);
      if (comparison==='drafts') return {id,occupiedMicros:report.occupiedMicros,
        results:report.results.map(({kind,trialId,knownMicros,heldMicros})=>({kind,trialId,knownMicros,heldMicros}))};
      return report;
    }
    throw new Error('Missing credential');
  } finally {
    input.close();
    process.off('SIGTERM',cancel);
    process.off('SIGINT',cancel);
  }
}
try { console.log(JSON.stringify(await main())); }
catch {
  console.error('配对实验已停止。请核对冻结、领取、计量及回收记录，不自动重放。');
  process.exitCode=1;
}
