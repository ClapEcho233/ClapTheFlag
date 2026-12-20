import { randomUUID } from 'node:crypto';
import { isFact, type Entry, type Reader } from './ledger.js';
import type { Revision } from './store.js';

type Relation = Revision & { type: 'refines' | 'replaces' };
type Progress = 'open' | 'testing' | 'confirmed' | 'refuted' | 'abandoned';
export type Intent = Revision & {
  trialId: string; workspace: string; branchId: string; author: string; action: string; ledgerRev: number;
  status: 'inferred'; state: Progress; goal: string; basis: Revision[]; results: Revision[];
  method?: string; condition?: string; appliesTo?: string; reopenWhen?: string; reopened?: string;
  relation?: Relation;
};
export type IntentRecord = Intent & { invalid: string | null };
export const intentFacts = (i: Intent) => [...i.basis, ...i.results];

const nextStates: Record<Progress, Progress[]> = {
  open: ['open', 'testing', 'abandoned'], testing: ['testing', 'confirmed', 'refuted', 'abandoned'],
  confirmed: ['open'], refuted: ['open'], abandoned: ['open'],
};
const fields = ['goal', 'condition', 'appliesTo', 'reopenWhen', 'method', 'reopened'] as const;
const keys = ['kind', 'id', 'rev', 'state', 'relation', 'basis', 'results', ...fields];

function reference(value: unknown): Revision {
  if (!value || typeof value !== 'object' || Object.keys(value).length !== 2 ||
      !('id' in value) || !('rev' in value) || typeof value.id !== 'string' || !value.id ||
      !Number.isSafeInteger(value.rev) || Number(value.rev) <= 0) throw new Error('Invalid revision');
  return { id: value.id, rev: Number(value.rev) };
}

function references(value: unknown, visible: Entry[]) {
  if (!Array.isArray(value)) throw new Error('Invalid intent references');
  const refs = value.map(reference);
  if (new Set(refs.map(r => r.id)).size !== refs.length || refs.some(r =>
    !visible.some(e => e.id === r.id && e.rev === r.rev && isFact(e) && e.citations.length))) {
    throw new Error('Intent requires visible, exact fact revisions');
  }
  return refs;
}

// Facts are resolved by the ledger inside the same write transaction. Never
// copy their quotes, inherit their status or infer a result from chronology.
export function proposeIntent(input: Record<string, unknown>, context: {
  reader: Reader; workspace: string; action: string; ledgerRev: number;
  visible: Entry[]; history: IntentRecord[]; resultAction: (ref: Revision) => boolean;
}): Intent {
  const { reader, workspace, action, ledgerRev, visible, history } = context;
  if (input.kind !== 'intent' || Object.keys(input).some(k => !keys.includes(k))) throw new Error('Invalid intent proposal');
  for (const f of fields) {
    const value = input[f];
    if (value !== undefined && (typeof value !== 'string' || !value.trim() || value.length > 2000)) throw new Error('Invalid intent text');
  }
  const basis = references(input.basis, visible);
  if (typeof input.goal !== 'string' || !basis.length) throw new Error('Intent needs a goal and basis');
  const previous = history.findLast(i => i.id === input.id);
  if (input.id !== undefined || input.rev !== undefined) {
    if (!previous || previous.rev !== input.rev || previous.author !== reader.id || previous.branchId !== reader.branchId) {
      throw new Error('Stale or inaccessible intent');
    }
  }
  const state = (input.state ?? previous?.state ?? 'open') as Progress;
  if (previous ? !nextStates[previous.state].includes(state) : state !== 'open') throw new Error('Invalid progress transition');
  const reopen = !!previous && state === 'open' && previous.state !== 'open';
  if (reopen !== !!input.reopened) throw new Error('Explain how the reopen condition was met');
  const results = references(input.results ?? (reopen ? [] : previous?.results ?? []), visible);
  if (results.some(r => !context.resultAction(r) || basis.some(b => b.id === r.id))) throw new Error('Missing verification action');
  if (state === 'open' && results.length) throw new Error('Open intent cannot declare results');
  if ((state === 'confirmed' || state === 'refuted') && !results.length) throw new Error('Missing verification results');
  if ((state === 'refuted' || state === 'abandoned') && !input.condition) throw new Error('Missing stop condition');
  if (state === 'refuted' && !input.appliesTo) throw new Error('Missing scope');
  const id = previous?.id ?? randomUUID();
  let relation = previous?.relation;
  if (input.relation !== undefined) {
    const endpoint = input.relation;
    if (!endpoint || typeof endpoint !== 'object' || !('type' in endpoint) ||
        !['refines', 'replaces'].includes(String(endpoint.type))) throw new Error('Invalid relation');
    const { type, ...toward } = endpoint;
    const ref = reference(toward);
    const target = history.findLast(i => i.id === ref.id);
    if (!target || target.invalid || target.rev !== ref.rev || target.workspace !== workspace) throw new Error('Invisible intent endpoint');
    relation = { ...ref, type: type as Relation['type'] };
  }
  // Check the full set of declared edges, including old revisions. An older
  // endpoint must not become a way to link a descendant back to itself.
  const seen = new Set<string>();
  const pending = relation ? [relation.id] : [];
  while (pending.length) {
    const node = pending.pop()!;
    if (node === id) throw new Error('Intent cycle');
    if (seen.has(node)) continue;
    seen.add(node);
    for (const i of history) if (i.id === node && i.relation) pending.push(i.relation.id);
  }
  return {
    id, rev: (previous?.rev ?? 0) + 1, trialId: reader.trialId, workspace, branchId: reader.branchId!,
    author: reader.id, action, ledgerRev, status: 'inferred', state, goal: input.goal, basis, results,
    ...Object.fromEntries(fields.filter(f => typeof input[f] === 'string').map(f => [f, input[f]])),
    ...(relation && { relation }),
  };
}

export function intentBlock(i: Intent) {
  if (i.state === 'confirmed' || i.state === 'abandoned' && !i.results.length) return null;
  const refs = (list: Revision[]) => list.map(r => r.id + '@' + r.rev).join(', ');
  const failed = i.state === 'refuted' || i.state === 'abandoned';
  const label = i.state === 'abandoned' ? '已放弃，未证伪' : i.state;
  const details = [
    failed ? i.condition : i.goal, !failed && i.method, !failed && i.condition, i.appliesTo,
    i.reopenWhen && '重开条件 ' + i.reopenWhen, '依据 ' + refs(i.basis),
    i.results.length && '产出 ' + refs(i.results),
  ].filter(Boolean).join(' · ');
  return `- [意图·推测·${label}] ${details}`;
}
