import { fauxAssistantMessage, fauxToolCall, type JsonObject, type TranscriptContext } from '@earendil-works/pi-ai';
import type { ReviewPackage } from '../evidence/review.js';
import type { Supplier } from '../runtime/calls.js';
import type { PublicTask } from '../material.js';

export const note: PublicTask = {
  source: 'synthetic', id: 'meeting-note', prompt: '写出笔记中最后一次确认的会议室。',
  materials: [{ name: 'note.txt', text: '拟用 A 室\n确认改用 B 室' }],
};
export const scenarios = ['accepted', 'no-candidate', 'timeout'] as const;
export const checks = ['cancel', 'rejected', 'solve-deadline', 'evidence', 'inline', 'clean-room', 'retry-candidate'] as const;
export type Scenario = typeof scenarios[number] | typeof checks[number];

export function tool(name: string, args: JsonObject) {
  return { reply: fauxAssistantMessage(fauxToolCall(name, args), { stopReason: 'toolUse' }) };
}
export const answer = (text: string) => ({ reply: fauxAssistantMessage(text) });
export function lastTool(context: TranscriptContext) {
  const message = context.messages.findLast(m => m.role === 'toolResult');
  const content = message?.role === 'toolResult' ? message.content[0] : undefined;
  if (content?.type !== 'text') throw new Error('Missing tool output');
  return content.text;
}

// Only the synthetic supplier knows these fixture replies. The controller does
// not select a strategy from the task, prompt, material, or previous score.
export function fixture(scenario: Scenario, completed = 0): Supplier {
  let turn = completed;
  return ({ context, request }) => {
    if (request.purpose === 'review') {
      const input = context.messages[0]!;
      const pkg = JSON.parse(String(input.content)) as ReviewPackage;
      const supported = pkg.evidence.some(e => e.slice.includes('确认改用 B 室'));
      return answer(JSON.stringify({ verdict: supported ? 'supported' : 'unsupported',
        citations: pkg.evidence.map(e => e.citation), basis: '模拟审校，核对原文范围' }));
    }
    if (request.purpose !== 'main') return answer(JSON.stringify('ok'));
    ++turn;
    if (scenario === 'evidence') {
      if (turn === 1) return tool('ctf_material', { name: 'note.txt' });
      if (turn === 2) return tool('ask_memory', { query: '确认改用 B 室', name: 'note.txt' });
      if (turn === 3) {
        const { slices } = JSON.parse(lastTool(context));
        const pointer = slices.find((s: { field: string; quote: string }) => s.field === 'result' && s.quote.includes('确认改用'));
        if (!pointer) throw new Error('Missing evidence');
        return tool('propose_note', { kind: 'fact', topic: 'meeting-room', assertion: '最后确认的是 B 室',
          citations: [pointer], verify: true });
      }
      if (turn === 4) return tool('ctf_submit', { candidate: 'B 室' });
    }
    if (scenario === 'inline') {
      if (turn === 1) {
        const parts = JSON.parse(String(context.messages.find(m => m.role === 'user')?.content));
        const { field: name, version, text } = parts[1];
        const quote = text.split('\n')[1];
        const end = Buffer.byteLength(text);
        return tool('propose_note', { kind: 'observe', citation: {
          name, version, field: 'result', start: end - Buffer.byteLength(quote), end, quote,
        } });
      }
      if (turn === 2) return tool('ctf_submit', { candidate: 'B 室' });
    }
    if (scenario === 'clean-room' && turn === 1) return tool('request_clean_room', {});
    if (['rejected', 'retry-candidate'].includes(scenario) && turn === 1) return tool('ctf_submit', { candidate: 'A 室' });
    if ((['accepted', 'timeout'].includes(scenario) && turn === 1) ||
        (['clean-room', 'retry-candidate'].includes(scenario) && turn === 2)) return tool('ctf_submit', { candidate: 'B 室' });
    return answer('模拟任务已结束。');
  };
}
