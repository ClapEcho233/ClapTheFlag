import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { normalizeContext } from '@earendil-works/pi-ai';
import { OFFLINE_MODEL, snapshot, type Packet } from '../src/runtime/calls.js';
import { categories, purposes, roleFor, type Purpose } from '../src/runtime/policy.js';
import { Ledger, type Scope } from '../src/runtime/ledger.js';

export const usage = (input = 20) => ({ input, output: 0, cacheRead: 0, cacheWrite: 0 });
export function scope(job = randomUUID() as string): Scope {
  return {
    job, worker: 'worker', trial: job, batch: 'batch', global: 'global', identity: 'pinned', recipient: OFFLINE_MODEL,
    solveAt: 1_000_000, judgeAt: 1_005_000, totalAt: null,
    limits: { job: { micros: 3500000 }, batch: { micros: 4000000 }, global: {}, maxOutputTokens: 512,
      contextWindow: 100000, cleanRoomRetries: 1 },
    price: { unit: 1, input: 1, output: 1, cacheRead: 1, cacheWrite: 1 },
    grants: purposes.map(purpose => ({ recipient: OFFLINE_MODEL, purpose, role: roleFor[purpose],
      categories: [...categories], versions: ['v1'], revision: 'grant1', expires: 1000000 })),
  };
}
export function lab(t: TestContext, plan = scope()) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-unit-'));
  const db = join(dir, 'ledger.sqlite');
  const clock = { now: 100 };
  const book = new Ledger(db, () => clock.now);
  const binding = book.open(plan, 'generation');
  const reader = new Ledger(db, () => clock.now, true);
  t.after(() => {
    reader.close();
    book.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return { dir, db, plan, book, reader, clock, binding };
}
export function packet(purpose: Purpose, action: string = purpose): Packet {
  const manifest = [{ category: 'prompt' as const, versions: ['v1'] }];
  if (purpose !== 'main') return snapshot(purpose, action, 'note', manifest);
  return { action, purpose, manifest, context: normalizeContext({ messages: [
    { role: 'user', content: '"note"', timestamp: 0 },
  ] }) };
}
export const check = { stopped: true, authorized: true, isolated: true, workspace: 'generation', identity: 'pinned' };
