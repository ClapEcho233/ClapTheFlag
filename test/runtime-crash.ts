import { convertToLlm } from '@earendil-works/pi-coding-agent';
import { appendFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { runAgentLoop } from '@earendil-works/pi-agent-core';
import { fauxAssistantMessage, fauxToolCall, normalizeContext } from '@earendil-works/pi-ai';
import { obj } from '@earendil-works/pi-schema';
import { Controls, type Command, type Operator } from '../src/batch/control.js';
import { SolverMemory } from '../src/evidence/session.js';
import { EvidenceStore } from '../src/evidence/store.js';
import { completionCheck, isolatedRequest, questionVersion } from '../src/runtime/auxiliary.js';
import { Calls, inputSize, model } from '../src/runtime/calls.js';
import { Ledger } from '../src/runtime/ledger.js';
import { digest } from '../src/runtime/policy.js';
import { packet, scope, usage } from './runtime-lab.js';

type Experiment = 'semantic' | 'organize';
export const auxiliaries = ['review', 'question', 'compression', 'completion'] as const;
type Auxiliary = typeof auxiliaries[number];
const question = { operator: 'reader', id: 'ask-once', text: 'What phase?' };
const message = (content: string) => ({ role: 'user' as const, content, timestamp: 0 });
const required = message('Retain every condition. '.repeat(12));
const short = { id: 'first', text: 'observation', versions: ['v1'] };
const full = { id: 'both', text: short.text + '\ncondition', versions: ['v1'] };

export function crashPlan(purpose: Experiment | Auxiliary) {
  const plan = scope();
  plan.retry = { max: 1, waitMs: 0, faults: ['busy'] };
  plan.limits.job.tokens = 100_000;
  if (purpose === 'compression') {
    const context = normalizeContext({ messages: [required, message(full.text)] });
    plan.limits.contextWindow = inputSize(context) + plan.limits.maxOutputTokens;
  }
  if (purpose === 'question') {
    plan.grants.find(g => g.purpose === purpose)!.versions =
      [questionVersion(question.operator, question.id, question.text)];
  }
  return plan;
}

async function askOnce(db: string, calls: Calls, now: () => number, replay: boolean) {
  const target = calls.binding.job;
  const user = Symbol(), approver = Symbol();
  const command: Command = {
    id: question.id, target, version: 'v1', operation: 'question', parameter: question.text, maxMicros: 2000,
  };
  const controls = new Controls(db, {
    now, actors: new Map<symbol, Operator>([
      [user, { id: question.operator, role: 'operator', targets: [target] }],
      [approver, { id: 'approver', role: 'approver', targets: [target] }],
    ]),
    dispatcher: {
      calls: () => calls, perform: async () => assert.fail('Unexpected control action'),
      inspect: () => ({ phase: 'running', version: 'v1', blind: false, allowed: ['question'], availableMicros: 2000 }),
    },
  });
  try {
    const granted = controls.approve(approver, {
      id: 'grant', target, commandId: command.id, requester: question.operator, operation: 'question',
      version: command.version, parameterHash: digest(command.parameter), expires: 500, maxMicros: command.maxMicros,
    });
    assert.equal(granted, !replay);
    const response = await controls.execute(user, command);
    const history = controls.history(user, target);
    for (const name of ['approved', 'accepted']) assert.equal(history.filter(e => e.name === name).length, 1);
    return response;
  } finally { controls.close(); }
}

export async function auxiliaryAction(db: string, calls: Calls, purpose: Auxiliary, now: () => number, replay = false) {
  switch (purpose) {
    case 'question': return askOnce(db, calls, now, replay);
    case 'completion':
      // The real loop records its conclusion before starting this advisory.
      if (!replay) calls.book.conclude(calls.binding, 'completed');
      return completionCheck(calls, true, ['v1'], 'completed');
    case 'compression': return isolatedRequest(calls, purpose, 'same-action', { history: short.text }, ['v1']);
    case 'review': return isolatedRequest(calls, purpose, 'same-action',
      { claim: 'initial plan', evidence: [{ slice: 'initial plan' }] }, ['v1']);
  }
}

// Both processes open the same evidence ledger but get different run IDs.
export function crashMemory(db: string, calls: Calls, purpose: Experiment, now: () => number, onCall?: () => void) {
  const { job, worker, branch, epoch } = calls.binding;
  const { plan, workspace } = calls.book.state(job);
  calls.source('v1', 'attachment');
  return new SolverMemory(new EvidenceStore(db + '.memory.sqlite', { now }), {
    trialId: plan.trial, jobId: job, workerId: worker, branchId: branch, runId: 'run-' + epoch, workspace,
    now, active: () => calls.book.active(calls.binding).ok, retainUntil: 5000, deadline: plan.solveAt,
    memoryAgent: true, simulated: true, semantic: purpose === 'semantic', organize: purpose === 'organize',
    call: (purpose, action, value, refs, signal, limit) => {
      onCall?.();
      return isolatedRequest(calls, purpose, action, value, refs, signal, [], limit);
    },
  });
}

export function memoryAction(memory: SolverMemory, purpose: Experiment, traceId: string) {
  if (purpose === 'organize') return memory.handoff('same-action', 'compaction', [traceId]);
  return memory.tool('same-action', 'ask_memory', { query: 'Where should we gather?', version: 'v1', semantic: true });
}

const stop = () => process.kill(process.pid, 'SIGKILL');

export async function crashLoop(db: string, calls: Calls, boundary?: string) {
  const { binding, book } = calls;
  // Use an explicit, fixed system message, as the project does on its first
  // turn. Let Pi attach the same tool declaration before and after a crash.
  return runAgentLoop([{ role: 'system', content: 'fixture', timestamp: 0 }, message('note')], { messages: [], tools: [
    { name: 'note', description: 'fixture', label: 'fixture', parameters: obj({}), execute: async id => {
      if (book.beginEffect(binding, id, 'note', {}) === 'execute') appendFileSync(db + '.effect', 'once');
      if (boundary === 'effect') stop();
      book.endEffect(binding, id, 'record');
      if (boundary === 'committed') stop();
      return { content: [], details: {}, terminate: true };
    } },
  ] }, { model, toolExecution: 'sequential', convertToLlm }, () => {}, calls.signal,
  calls.stream(context => ({ ...packet('main'), context })));
}

if (import.meta.main) {
  const [db, boundary, job, purpose = 'main'] = process.argv.slice(2);
  if (!db || !boundary || !job) throw new Error('Missing test scope');
  const retry = purpose === 'retry';
  const now = () => 101;
  const book = new Ledger(db, now);
  const binding = book.state(job).active;
  const calls = new Calls(book, binding, ({ request, context }) => {
    appendFileSync(db + '.receipts', request.id + '\n');
    if (retry && request.index === 0) {
      return { reply: fauxAssistantMessage([], { stopReason: 'error' }), transient: 'busy', usage: usage(2) };
    }
    if (boundary === 'sent') stop();
    if (purpose === 'main' || retry) {
      return { reply: fauxAssistantMessage(fauxToolCall('note', {}, { id: 'tool1' }), { stopReason: 'toolUse' }),
        usage: usage(17) };
    }
    const { slices } = JSON.parse(String(context.messages[0]!.content));
    const answer = purpose === 'organize' ? { observations: slices } :
      purpose === 'semantic' ? { answers: [{ text: 'unverified suggestion', citations: slices }] } :
      purpose === 'compression' ? [full.id] : purpose === 'review' ? { verdict: 'supported' } : 'ok';
    appendFileSync(db + '.replies', request.id + '\n');
    return { reply: fauxAssistantMessage(JSON.stringify(answer)),
      usage: boundary === 'unknown' ? null : boundary === 'partial' ? { input: 7, output: 3 } : usage(17) };
  }, now, (phase, request) => {
    if (retry && request.index === 0) {
      if (phase === 'settled' && boundary === 'retry-wait') stop();
      return;
    }
    if (boundary === 'cancelled' && phase === 'streaming') {
      // Crash immediately after durable cancellation, before the adapter can
      // complete settlement or return its already buffered response.
      void calls.stop('cancelled');
      assert.ok(calls.signal.aborted);
      assert.equal(book.state(job).phase, 'cancelled');
      stop();
    }
    if (phase === boundary || (phase === 'settled' && boundary === 'partial')) stop();
  });
  if (purpose === 'semantic' || purpose === 'organize') {
    const memory = crashMemory(db, calls, purpose, now);
    const { traceId } = memory.capture('source', { name: 'memo', version: 'v1', args: { name: 'memo' },
      result: 'initial plan\nfinal plan', exit: 'success' });
    const result = await memoryAction(memory, purpose, traceId);
    if (boundary === 'applied' || boundary === 'unknown') {
      if (!result.text.includes(purpose === 'organize' ? 'final plan' : 'unverified suggestion')) {
        throw new Error('Auxiliary request did not reach the consumer');
      }
      stop();
    }
    memory.close();
    memory.store.close();
  } else if (purpose !== 'main' && !retry) {
    const kind = auxiliaries.find(p => p === purpose);
    assert.ok(kind);
    const result = await auxiliaryAction(db, calls, kind, now);
    if (boundary === 'applied' || boundary === 'unknown') {
      if (kind === 'question') assert.deepEqual(result, { decision: 'done', replayed: false, answer: 'ok' });
      if (kind === 'compression') assert.deepEqual(result, [full.id]);
      if (kind === 'completion') assert.equal(result, 'ok');
      if (kind === 'review') assert.deepEqual(result, { verdict: 'supported' });
      stop();
    }
  } else await crashLoop(db, calls, boundary);
  book.close();
  throw new Error('Crash boundary not reached');
}
