import { Ledger } from '../src/runtime/ledger.js';
import { previewCheck } from '../src/provider/plan.js';
import { simulateCheck } from '../src/provider/check.js';

const root = process.argv[2]!;
const practice = { root, directory: 'fixture', capMicros: 2_000_000, offlineWork: true as const, workIndex: true as const };
const preview = await previewCheck('flash', practice);
const finish = Ledger.prototype.finishRound;
Ledger.prototype.finishRound = function (...args) {
  const done = finish.apply(this, args);
  process.kill(process.pid, 'SIGKILL');
  return done;
};
await simulateCheck(root, 'flash', preview.approval, new AbortController().signal, async () => {
  const model = preview.model, id = 'offline';
  const call = { index: 0, id: 'call', type: 'function', function: { name: 'write_file',
    arguments: JSON.stringify({ path: 'work/script.py', text: 'print(sum(map(int,open("input").read().split())))' }) } };
  const body = [
    { model, id, choices: [{ index: 0, delta: { role: 'assistant', tool_calls: [call] }, finish_reason: null }] },
    { model, id, choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }] },
    { model, id, choices: [], usage: { prompt_tokens: 100, completion_tokens: 20, total_tokens: 120 } },
  ];
  return new Response(body.map(o => 'data: ' + JSON.stringify(o) + '\n\n').join('') + 'data: [DONE]\n\n',
    { headers: { 'content-type': 'text/event-stream' } });
}, practice);
