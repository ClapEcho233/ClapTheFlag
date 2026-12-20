import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { Ledger } from '../src/runtime/ledger.js';
import { inspectWorkspace, prepareWorkspace, releaseRegistered } from '../src/runtime/workspace.js';
import { performWork } from '../src/runtime/work.js';
import { digest } from '../src/runtime/policy.js';
import { scope } from './runtime-lab.js';

export function workLab(t: TestContext, index = false) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-work-test-'));
  const db = join(dir, 'state.sqlite');
  const now = { at: 1 };
  const book = new Ledger(db, () => now.at);
  const plan = { ...scope(), offlineWork: true as const, ...(index && { workIndex: true as const }) };
  const job = plan.job;
  book.prepare(job);
  const prepare = () => prepareWorkspace(book, job, dir, ['sample'], undefined, true);
  const ws = prepare(), proof = inspectWorkspace(ws);
  const binding = book.open(plan, proof);
  const head = () => book.workState(binding, proof);
  const stage = async (action: string, name: Parameters<typeof performWork>[4], args: Record<string, unknown>,
    signal = new AbortController().signal) => {
    assert.equal(book.beginEffect(binding, action, name, args, head().head), 'execute');
    const r = await performWork(book, binding, ws, action, name, args, signal);
    return { ...r, commit: () => book.endEffect(binding, action, digest(r.output), r.change) };
  };
  const run = async (...args: Parameters<typeof stage>) => {
    const r = await stage(...args);
    assert.ok(r.commit());
    return r;
  };
  t.after(() => {
    try { assert.ok(releaseRegistered(book, job, dir)); }
    finally { book.close(); rmSync(dir, { recursive: true, force: true }); }
  });
  return { dir, db, book, ws, binding, plan, job, proof, now, head, stage, run, prepare };
}
