import type { Answer } from './fake-model.js';
import { mockReviewer } from './reviewer.js';

// Stage 3 profile: the submission tool plus the offline memory tools, all in temporary config only.
export const memoryTools = ['ctf_submit', 'ctf_material', 'ask_memory', 'read_trace', 'propose_note'] as const;
const list = (names: readonly string[]) => '[' + names.map(n => JSON.stringify(n)).join(', ') + ']';
export const memoryConfig = `
[modes."claptheflag@1".tools]
permission_mode = "default"
allowed_tools = ${list(memoryTools)}
[modes."claptheflag@1".plugins.claptheflag]
allowed_tools = ${list(memoryTools)}
read_only_tools = ${list(['ctf_material', 'ask_memory', 'read_trace'])}
auto_approve_tools = ${list(['ctf_submit', 'propose_note'])}
[modes."claptheflag@1".plugins.claptheflag.config]
offlineSubmission = true
offlineMemory = true
`;

// Simulated Memory Agent for the synthetic note only: a claim about Room B is supported when its
// cited slice is the confirming line. Everything else is "unsupported" and stays inferred.
export function noteReviewer() {
  return mockReviewer({ rules: [{
    when: pkg => pkg.target.assertion.includes('B 室') && pkg.evidence.some(e => e.slice.includes('确认改用 B 室')),
    verdict: 'supported', basis: 'the cited line confirms the change to Room B',
  }] });
}

type Pointer = { traceId: string; version: number; field: string; start: number; end: number; quote: string };

// Pick the first evidence pointer for a field from an ask_memory result.
function pointer(output: string | null, field: 'arguments' | 'result'): Pointer {
  const text = output ?? '';
  const { slices } = JSON.parse(text.slice(text.indexOf('{'))) as { slices: (Pointer & Record<string, unknown>)[] };
  const found = slices.find(s => s.field === field);
  if (!found) throw new Error('No evidence pointer');
  const { traceId, version, start, end, quote } = found;
  return { traceId, version, field, start, end, quote };
}

// Fixed replies; Saturn still decides when to call the model and the tools. Citations need trace IDs
// and byte ranges known only at run time, so some replies read the latest tool output.
export function evidenceScript(beforeSubmit?: () => void, options: { reproposeAfterBeforeSubmit?: boolean } = {}): Answer[] {
  let missingArg: Pointer | undefined;
  let roomB: Pointer | undefined;
  const material = (name: string): Answer => ({ tool: 'ctf_material', args: { name } });
  const ask = (query: string): Answer => ({ tool: 'ask_memory', args: { query } });
  const propose = (args: Record<string, unknown>): Answer => ({ tool: 'propose_note', args });
  const claimB = () => propose({ kind: 'fact', topic: 'meeting-room', assertion: '最后确认的是 B 室', citations: [roomB], verify: true });
  return [
    material('note.txt'),
    material('report.txt'),
    ask('report.txt'),
    ({ lastToolOutput }) => {
      missingArg = pointer(lastToolOutput, 'arguments');
      return ask('文件不存在');
    },
    ({ lastToolOutput }) => propose({
      kind: 'attempt_failed', topic: 'material/report.txt', assertion: '本次读取 report.txt 未找到文件',
      citations: [missingArg, pointer(lastToolOutput, 'result')], appliesTo: '本试验公开材料',
    }),
    ask('拟用 A 室'),
    ({ lastToolOutput }) => propose({
      kind: 'fact', topic: 'meeting-room', assertion: '会议最终在 A 室', citations: [pointer(lastToolOutput, 'result')], verify: true,
    }),
    ask('确认改用 B 室'),
    ({ lastToolOutput }) => {
      roomB = pointer(lastToolOutput, 'result');
      return claimB();
    },
    () => claimB(),
    ...(options.reproposeAfterBeforeSubmit ? [
      () => {
        beforeSubmit?.();
        return claimB();
      },
      () => ({ tool: 'ctf_submit', args: { candidate: 'B 室' } }),
    ] : [
      () => {
        beforeSubmit?.();
        return { tool: 'ctf_submit', args: { candidate: 'B 室' } };
      },
    ]),
    { text: '模拟任务已结束。' },
    { text: JSON.stringify({ goalAchieved: true, isGenuineExternalBlocker: false }) },
  ];
}
