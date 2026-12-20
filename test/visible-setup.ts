// Setup lives only in the child. It exits before the continuation can see
// any closure, fixture names, IDs, partition count or cached program text.
import { randomUUID } from 'node:crypto';
import { Ledger } from '../src/runtime/ledger.js';
import { previewCheck } from '../src/provider/plan.js';
import { simulateCheck } from '../src/provider/check.js';
import { visibleAction } from './visible-work.js';

const [root, goals, index] = process.argv.slice(2);
const practice = { root: root!, directory: 'fixture', capMicros: 2_000_000, offlineWork: true as const,
  ...(index === 'on' && { workIndex: true as const }) };
const preview = await previewCheck('flash', practice);
const path = 'work/p' + randomUUID() + '.py', target = 'work/d' + randomUUID() + '.json';
const parts = 24;
let goal: { id: string; rev: number } | undefined;
let edits = 0;
const finish = Ledger.prototype.finishRound;
Ledger.prototype.finishRound = function (...args) {
  const done = finish.apply(this, args);
  if (done && edits === parts && args[3]?.tools?.[0]?.tool === 'edit_file') process.kill(process.pid, 'SIGKILL');
  return done;
};
function respond(name: string, args: object) {
  const model = preview.model, id = 'offline';
  const call = { index: 0, id: 'call', type: 'function', function: { name, arguments: JSON.stringify(args) } };
  const body = [
    { model, id, choices: [{ index: 0, delta: { role: 'assistant', tool_calls: [call] }, finish_reason: null }] },
    { model, id, choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }] },
    { model, id, choices: [], usage: { prompt_tokens: 100, completion_tokens: 20, total_tokens: 120 } },
  ];
  return new Response(body.map(o => 'data: ' + JSON.stringify(o) + '\n\n').join('') + 'data: [DONE]\n\n',
    { headers: { 'content-type': 'text/event-stream' } });
}
const result = await simulateCheck(practice.root, 'flash', preview.approval, new AbortController().signal, async (_, init) => {
  const wire = String(init!.body);
  const tool = JSON.parse(wire).messages.findLast((m: { role: string }) => m.role === 'tool');
  if (!tool) {
    const first = visibleAction(wire);
    return respond(first.name, first.args);
  }
  const last = JSON.parse(tool.content);
  if (goals === 'on' && !goal) {
    if (last.traceId) {
      const quote = '{"files":[]';
      return respond('propose_note', { kind: 'observe', citation: { traceId: last.traceId, version: last.version,
        field: 'result', start: 0, end: quote.length, quote } });
    }
    if (last.status === 'observed') return respond('propose_note', { kind: 'intent', goal: '核对平方和',
      basis: [{ id: last.id, rev: last.rev }] });
    if (last.state !== 'open') throw new Error('Missing setup goal');
    goal = { id: last.id, rev: last.rev };
  }
  const link = goal && practice.workIndex ? { goal } : {};
  if (!last.work?.changes) {
    return respond('write_file', { path, ...link, text: 'import json\nxs=list(map(int,open("input").read().split()))\ns=[]\n# add\n' +
      'json.dump(s,open("' + target + '","w"))\nprint(chr(1)*64000)\n' });
  }
  const version = last.work.changes[0].version;
  const line = 's.append(sum(x*x for x in xs[' + edits++ + '::' + parts + ']))';
  return respond('edit_file', { path, version, ...link, find: '# add', text: line + (edits === parts ? '' : '\n# add') });
}, practice);
throw new Error('Setup did not reach the checkpoint: ' + result.reason);
