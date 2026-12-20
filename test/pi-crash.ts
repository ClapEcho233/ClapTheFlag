import { writeSync } from 'node:fs';
import { runNote } from '../src/offline/run.js';
import { answer, tool } from '../src/offline/fixtures.js';
import { releaseWorkspace } from '../src/runtime/workspace.js';
import { Evaluation } from '../src/evaluation.js';
import { Ledger } from '../src/runtime/ledger.js';

const [database, publicJudge, at] = process.argv.slice(2);
if (!database || !publicJudge || !at) throw new Error('Missing fixture options');
let checkpoint: string;
function crash(stage: string) {
  if (stage !== at) return;
  writeSync(1, checkpoint);
  process.kill(process.pid, 'SIGKILL');
}

// Interpose only in this sacrificial process. No runtime hook is allowed to
// interleave with the transaction that starts a trial.
const start = Evaluation.prototype.start;
Evaluation.prototype.start = function (trialId, preparation) {
  const job = start.call(this, trialId, preparation);
  checkpoint = JSON.stringify({ trialId, epoch: 0, job });
  crash('preparing');
  return job;
};
const record = Ledger.prototype.resource;
Ledger.prototype.resource = function (job, resource) {
  record.call(this, job, resource);
  if (resource.state === 'planned') crash(resource.proof ? 'copying' : 'allocated');
  if (resource.state === 'held') crash('held');
};
const bind = Evaluation.prototype.bind;
Evaluation.prototype.bind = function (id, host) {
  checkpoint = JSON.stringify({ ...JSON.parse(checkpoint), epoch: 1 });
  crash('unbound');
  bind.call(this, id, host);
};

await runNote(database, 'accepted', {
  config: { maxRounds: 2 },
  mockJudge: {
    identity: JSON.parse(publicJudge),
    acceptSubmission: submission => {
      if (at !== 'waiting') throw new Error('Parent judge not bound in worker');
      checkpoint = JSON.stringify({ ...JSON.parse(checkpoint), submission });
    },
    deliver: () => [],
  },
  supplier: () => at === 'waiting' ? tool('ctf_submit', { candidate: 'B 室' }) :
    ['stopped', 'terminal', 'released'].includes(at) ? answer('结束') : tool('ask_memory', { query: '确认' }),
  probe: stage => crash(stage),
  onReady: ({ calls, trialId, control }) => {
    checkpoint = JSON.stringify({ trialId, epoch: calls.binding.epoch, job: calls.binding.job });
    crash('ready');
    if (at === 'pausing') { control.pause('pause'); crash('pausing'); }
  },
  onBoundary: ({ evaluation, trialId }) => {
    crash('tools');
    if (at === 'waiting') {
      evaluation.finish(trialId, evaluation.worker(trialId).host!.runId, 'completed');
      crash('waiting');
    }
  },
  observe: ({ evaluation, trialId, workspace, calls }) => {
    crash('stopped');
    if (at === 'terminal' || at === 'released') {
      evaluation.stop(trialId, 'cancelled');
      crash('terminal');
      evaluation.cleanup(trialId, 'releasing');
      if (!releaseWorkspace(calls.book, workspace)) throw new Error('Test workspace not released');
      crash('released');
    }
  },
});
throw new Error('Crash condition not reached');
