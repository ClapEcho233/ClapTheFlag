import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Reader } from '../src/evidence/ledger.js';
import { MemoryAgent } from './evidence-legacy.js';
import { sha256 } from '../src/evidence/traces.js';
import { mockReviewer } from './evidence-reviewer.js';
import { fullConfig, lab, meter, NOTE, TRIAL } from './evidence-lab.js';

const supportsAll = [{ when: () => true, verdict: 'supported' as const, basis: 'synthetic rule' }];

test('T30 after the run, a read-only reopen verifies text, range and context and rebuilds the deleted brief', async t => {
  const l = lab(t);
  const { traceId } = l.record('c-note', 'read_note', { path: 'note.txt' }, NOTE, { retainUntil: 10_000 });
  const first = l.cite(l.solver, traceId, 'result', '拟用 A 室');
  const second = l.cite(l.solver, traceId, 'result', '确认改用 B 室');
  l.store.observe(TRIAL, first);
  l.store.observe(TRIAL, second);
  const claim = l.store.propose(l.solver, { kind: 'fact', topic: 'meeting-room', assertion: '最后确认的是 B 室', citations: [second] });
  l.store.propose(l.solver, { kind: 'note', topic: 'meeting-room', assertion: '会议最终在 A 室', citations: [first] });
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });
  await agent.process(TRIAL, agent.request(TRIAL, claim.id, { requester: 'worker:w1' }).request.id);
  const grantId = l.store.grantAccess(TRIAL, { readerId: 'auditor', audit: true });
  const auditor: Reader = { trialId: TRIAL, id: 'auditor', grantId };
  assert.throws(() => l.store.observe(TRIAL, { traceId: 'brief-sentence', version: 1, field: 'result', start: 0, end: 3, quote: 'Cla' }),
    /unknown_trace/, 'a brief is never a citation source');

  const brief = l.store.issueBrief(l.solver, 'compaction');
  l.store.markBrief(TRIAL, brief.id!, 'submitted');
  l.store.markBrief(TRIAL, brief.id!, 'visible');
  l.store.deleteBrief(TRIAL, brief.id!);
  assert.throws(() => l.store.rerender(l.solver, brief.id!), /deleted/);
  assert.equal(l.store.cachedBrief(l.solver, 'compaction'), null);

  l.at(500);
  const ro = l.reopen(true);
  const rebuilt = ro.render(l.solver, 'compaction');
  assert.deepEqual([rebuilt.text, rebuilt.entries, rebuilt.ledgerRev, rebuilt.pendingReviews, rebuilt.tokens],
    [brief.text, brief.entries, brief.ledgerRev, brief.pendingReviews, brief.tokens]);
  const pointer = `  引文 ${traceId}@v1 result[${second.start},${second.end})`;
  const source = rebuilt.text.indexOf(pointer + ' 「确认改用 B 室」');
  const claimAt = rebuilt.text.indexOf('[已核验] fact · meeting-room：最后确认的是 B 室\n' + pointer + ' 见上\n  核验 ');
  assert.ok(source >= 0 && source < claimAt);
  assert.equal(rebuilt.text.split('「确认改用 B 室」').length - 1, 1);

  const raw = ro.readTrace(auditor, 'audit', { traceId, version: 1, field: 'result' });
  assert.ok(raw.status === 'ok' && raw.text === NOTE && raw.sha256 === sha256(NOTE));
  const verified = ro.entry(auditor, 'audit', claim.id)!;
  assert.equal(verified.status, 'verified');
  assert.deepEqual(ro.locate(auditor, 'audit', verified.citations[0]), { ok: true, before: '拟用 A 室\n', after: '' });
  const range = ro.readTrace(auditor, 'audit', { traceId, version: 1, field: 'result', start: 13, end: 31 });
  assert.ok(range.status === 'ok' && range.text === '确认改用 B 室' && range.before === '拟用 A 室\n');
  const audit = ro.audit(auditor);
  assert.deepEqual(audit.revisions.filter(e => e.id === claim.id).map(e => e.status), ['inferred', 'verified']);
  assert.ok(audit.events.some(e => e.name === 'brief_deleted') && audit.events.some(e => e.name === 'brief_visible'));
  assert.deepEqual(ro.readTrace({ trialId: TRIAL, id: 'auditor' }, 'audit', { traceId, version: 1, field: 'result' }),
    { status: 'denied', reason: 'audit_grant_required' });
  assert.throws(() => ro.issueBrief(l.solver, 'compaction'), /readonly|read-only/i);
});

test('T30 forbidden fields, revoked access and expired retention restrict review and block promotion', async t => {
  const l = lab(t);
  const { traceId } = l.record('c-dir', 'list_dir', { path: 'private-dir' }, 'a.txt\nb.txt', { allowed: ['result'], retainUntil: 10_000 });
  const grantId = l.store.grantAccess(TRIAL, { readerId: 'auditor', audit: true });
  const auditor: Reader = { trialId: TRIAL, id: 'auditor', grantId };
  for (const [reader, purpose] of [[l.solver, 'query'], [auditor, 'audit']] as const) {
    assert.deepEqual(l.store.readTrace(reader, purpose, { traceId, version: 1, field: 'arguments' }),
      { status: 'missing', reason: 'not_permitted_by_retention' });
  }
  assert.deepEqual(l.store.suggest(l.solver, 'query', { traceId, version: 1, field: 'arguments' }, 'private-dir'), []);
  assert.deepEqual(l.store.locate(l.solver, 'query', { traceId, version: 1, field: 'arguments', start: 0, end: 2, quote: '{"' }),
    { ok: false, reason: 'field_missing' });

  l.store.revokeAccess(TRIAL, grantId);
  assert.deepEqual(l.store.readTrace(auditor, 'audit', { traceId, version: 1, field: 'result' }),
    { status: 'denied', reason: 'audit_grant_required' });

  const latest = l.cite(l.solver, traceId, 'result', 'b.txt');
  const obs = l.store.observe(TRIAL, latest);
  const guess = l.store.propose(l.solver, { kind: 'note', topic: 'files', assertion: 'b.txt 是最新文件', citations: [latest] });
  l.at(10_000);
  assert.deepEqual(l.store.readTrace(l.solver, 'query', { traceId, version: 1, field: 'result' }),
    { status: 'restricted', reason: 'retention_expired' });
  const reviewer = mockReviewer({ rules: supportsAll });
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: meter() });
  const blocked = agent.request(TRIAL, guess.id, { requester: 'worker:w1' });
  assert.deepEqual([blocked.request.state, blocked.request.reason, reviewer.calls], ['skipped', 'basis_restricted', 0]);
  assert.equal(l.store.entry(l.solver, 'query', guess.id), null, 'expired basis is hidden immediately for non-audit readers');
  assert.deepEqual(l.store.render(l.solver, 'compaction').entries, []);
  const auditReader: Reader = { trialId: TRIAL, id: 'auditor-2', grantId: l.store.grantAccess(TRIAL, { readerId: 'auditor-2', audit: true }) };
  assert.equal(l.store.entry(auditReader, 'audit', guess.id)?.status, 'inferred', 'a short quote alone cannot promote');
  const beforePurgeText = l.store.render(auditReader, 'audit').text;
  assert.match(beforePurgeText, /引文 .* 复核受限（原文已到期）$/m);
  assert.doesNotMatch(beforePurgeText, /「b\.txt」/);

  assert.equal(l.store.purgeExpired(TRIAL), 1);
  const trace = l.store.trace(l.solver, 'query', traceId, 1)!;
  assert.ok(trace.fields.result.purged && trace.fields.result.sha256 === sha256('a.txt\nb.txt'));
  assert.deepEqual(l.store.locate(l.solver, 'query', latest), { ok: false, reason: 'review_restricted' });
  assert.equal(l.store.entry(auditReader, 'audit', obs.id)?.status, 'contested');
  assert.equal(l.store.entry(auditReader, 'audit', guess.id)?.status, 'contested');
  assert.equal(l.store.entry(auditReader, 'audit', guess.id)?.citations[0]?.quote, '');
  const afterPurgeAudit = l.store.render(auditReader, 'audit').text;
  assert.match(afterPurgeAudit, /引文 .* 复核受限（原文已到期）$/m);
  assert.doesNotMatch(afterPurgeAudit, /「b\.txt」/);
  assert.equal(l.store.purgeExpired(TRIAL), 0);
});
