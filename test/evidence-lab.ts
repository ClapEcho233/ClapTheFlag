import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import type { SettledToolExecution } from '@saturn-universe/plugin-sdk';
import { toSnapshot, type FieldName } from '../src/evidence/capture.js';
import type { Reader } from '../src/evidence/ledger.js';
import type { ReviewConfig, ReviewMeter, Usage } from '../src/evidence/review.js';
import { EvidenceStore } from '../src/evidence/store.js';

export const TRIAL = 'trial-notes';
export const NOTE = '拟用 A 室\n确认改用 B 室';
type Outcome = SettledToolExecution['result']['outcome'];
type Host = { runId: string; agentSessionId: string };

export function settled(callId: string, toolName: string, args: unknown, outcome: Outcome | string,
  host: Host = { runId: 'run-1', agentSessionId: 'session-1' }): SettledToolExecution {
  const result = typeof outcome === 'string' ? { status: 'success', content: [{ type: 'text', text: outcome }] } : outcome;
  return {
    position: '1', runId: host.runId, agentSessionId: host.agentSessionId, role: 'main', toolCallId: callId, toolName,
    arguments: { kind: 'json', value: args }, result: { toolCallId: callId, outcome: result, effect: 'none' }, status: 'settled',
  } as unknown as SettledToolExecution;
}

export const fullConfig: ReviewConfig = {
  isolation: true, cancellation: true, metering: true, authorized: { review: true, dataUse: true },
};

export function meter(options: { deny?: boolean } = {}) {
  const reserved: { id: string; purpose: string; upperBound: Usage }[] = [];
  const settledCalls: { id: string; usage: Usage | null }[] = [];
  const released: string[] = [];
  const fake: ReviewMeter = {
    reserve(call) {
      if (options.deny) return false;
      reserved.push({ id: call.id, purpose: call.purpose, upperBound: call.upperBound });
      return true;
    },
    settle(id, usage) { settledCalls.push({ id, usage }); },
    release(id) { released.push(id); },
  };
  return Object.assign(fake, { reserved, settled: settledCalls, released });
}

export function lab(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'evidence-'));
  const file = join(dir, 'evidence.sqlite');
  let now = 0;
  const clock = () => now;
  let store = new EvidenceStore(file, { now: clock });
  t.after(() => {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  });
  store.registerTrial({ trialId: TRIAL, jobId: 'job-notes' });
  store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1', workspace: 'ws-1' });
  store.bindRun({ trialId: TRIAL, branchId: 'b1', runId: 'run-1', agentSessionId: 'session-1' });
  const solver: Reader = { trialId: TRIAL, id: 'solver-1', workerId: 'w1', branchId: 'b1' };
  return {
    file, solver,
    get store() { return store; },
    at(ms: number) { now = ms; },
    reopen(readOnly = false) {
      store.close();
      store = new EvidenceStore(file, { now: clock, readOnly });
      return store;
    },
    record(callId: string, tool: string, args: unknown, outcome: Outcome | string, options: {
      allowed?: FieldName[]; branchId?: string; host?: Host; retainUntil?: number; useUntil?: number; trialId?: string;
    } = {}) {
      const snapshot = toSnapshot(settled(callId, tool, args, outcome, options.host), options.allowed ?? ['arguments', 'result']);
      return store.putSnapshot({ trialId: options.trialId ?? TRIAL, branchId: options.branchId ?? 'b1' }, snapshot, {
        ...(options.retainUntil === undefined ? {} : { retainUntil: options.retainUntil }),
        ...(options.useUntil === undefined ? {} : { useUntil: options.useUntil }),
      });
    },
    cite(reader: Reader, traceId: string, field: FieldName, quote: string, version = 1) {
      const [citation] = store.suggest(reader, 'query', { traceId, version, field }, quote);
      assert.ok(citation, 'quote not found: ' + quote);
      return citation;
    },
  };
}
