import { type TranscriptContext } from '@earendil-works/pi-ai';
import type { ReviewLimit } from '../evidence/session.js';
import type { ReviewPackage } from '../evidence/review.js';
import type { Agent } from '../team/plan.js';
import { Calls, inputSize, Refusal, snapshot, type Packet } from './calls.js';
import { derived, digest, integer, isMemoryPurpose, upperBound, type Item } from './policy.js';

// The command must cover every retry permitted by the plan. The shared
// accounts admit one attempt at a time, including each technical retry.
function checkCommand(calls: Calls, packet: Packet, maxMicros: number) {
  const { plan } = calls.book.state(calls.binding.job);
  if (!plan.price) throw new Refusal('price');
  const amount = upperBound(plan.price, inputSize(packet.context), plan.limits.maxOutputTokens);
  if (amount.tokens > plan.limits.contextWindow) throw new Refusal('window');
  const balance = calls.book.balance(calls.binding.job);
  if (BigInt(amount.micros) * (1n + BigInt(plan.retry?.max ?? 0)) > BigInt(integer(maxMicros)) ||
      amount.micros > balance.micros.available! || amount.tokens > balance.tokens.available!) {
    throw new Refusal('exhausted');
  }
  calls.preflight(packet);
}

export function checkConflictReview(calls: Calls, preview: { pkg: ReviewPackage; versions: string[] }, maxMicros: number) {
  const { pkg, versions } = preview;
  checkCommand(calls, snapshot('review', 'review/' + pkg.requestId, pkg, [derived('brief', versions)]), maxMicros);
}

export async function isolatedRequest(calls: Calls, purpose: 'review' | 'organize' | 'semantic' | 'compression' |
  'completion' | 'question', action: string, value: unknown, versions: string[], signal?: AbortSignal,
  sources: readonly Item[] = [], limit?: ReviewLimit, protectInput?:number, solver?:Agent) {
  const request = snapshot(purpose, purpose + '/' + action, value, [derived('brief', versions), ...sources]);
  if (solver) {
    if (solver.role!=='main' || !isMemoryPurpose(purpose)) throw new Refusal('authorization');
    request.agent=solver;
  }
  if (protectInput!==undefined) request.protectInput=protectInput;
  if (limit) {
    if (purpose !== 'review' || !limit.authorized()) throw new Refusal('authorization');
    checkCommand(calls, request, limit.maxMicros);
  }
  const reply = await calls.call(request, signal, limit?.authorized);
  if (reply.stopReason !== 'stop' || reply.content.length !== 1 || reply.content[0]!.type !== 'text') {
    throw new Refusal('provider');
  }
  return JSON.parse(reply.content[0]!.text) as unknown;
}

// The frozen outbound version binds a single operator, command and exact
// question. A task-material grant cannot authorize arbitrary operator text.
export function questionVersion(operator: string, action: string, question: string) {
  return digest(['operator-question', operator, action, question]);
}

type Question = {
  operator: string; action: string; question: string; status: 'running' | 'preparing'; maxMicros?: number;
};

// This read-only check also runs before a single-use approval is consumed.
export function questionRequest(calls: Calls, options: Question) {
  const { operator, action, question, status, maxMicros } = options;
  const version = questionVersion(operator, action, question);
  if (![operator, action, question].every(s => typeof s === 'string' && !!s.trim()) ||
      !['running', 'preparing'].includes(status)) {
    throw new Refusal('authorization');
  }
  const packet = snapshot('question', 'question/' + digest([operator, action]), { question, phase: status },
    [{ category: 'prompt', versions: [version] }]);
  if (maxMicros !== undefined) checkCommand(calls, packet, maxMicros);
  else if (!calls.book.state(calls.binding.job).plan.price) throw new Refusal('price');
  return packet;
}

export async function operatorAnswer(calls: Calls, options: Question & {
  authorized: boolean; blind: boolean; versions?: string[]; signal?: AbortSignal; stillApproved?: () => boolean;
}) {
  const { operator, action, question } = options;
  if (options.authorized !== true || options.blind !== false ||
      (options.versions && !options.versions.includes(questionVersion(operator, action, question)))) {
    throw new Refusal('authorization');
  }
  const packet = questionRequest(calls, options);
  calls.book.notice(calls.binding, 'question', { operator: digest(operator), command: digest(action) });
  const reply = await calls.call(packet, options.signal, options.stillApproved);
  if (options.stillApproved && !options.stillApproved()) throw new Refusal('authorization');
  if (reply.stopReason !== 'stop' || reply.content.length !== 1 || reply.content[0]!.type !== 'text') {
    throw new Refusal('provider');
  }
  let value:unknown;
  try { value = JSON.parse(reply.content[0]!.text); } catch { throw new Refusal('provider'); }
  if (typeof value !== 'string') throw new Refusal('provider');
  return value;
}

export async function completionCheck(calls: Calls, enabled: boolean, versions: string[], status: string) {
  let result = 'disabled';
  const unsafe = ['safety_stop','permission_error','window_initial','budget_unavailable','metering_error','cancelled','interrupted',
    'environment_error','provider_error'].includes(status);
  if (enabled && !unsafe && calls.book.active(calls.binding).ok) {
    try {
      const answer = await isolatedRequest(calls, 'completion', String(calls.binding.epoch), { status }, versions);
      result = answer === 'ok' ? 'ok' : 'warning';
    } catch { result = 'unavailable'; }
  } else if (enabled) result = 'skipped';
  calls.book.notice(calls.binding, 'completion_check', { result, autoContinue: false });
  return result;
}

export function fits(context: TranscriptContext, calls: Calls) {
  const limits = calls.book.state(calls.binding.job).plan.limits;
  return calls.inputSize(context) + limits.maxOutputTokens <= limits.contextWindow;
}

