import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fauxAssistantMessage, fauxText, fauxToolCall } from '@earendil-works/pi-ai';
import { toSnapshot } from '../src/evidence/capture.js';
import { answer, lastTool, note, tool } from '../src/offline/fixtures.js';
import { runNote } from '../src/offline/run.js';
import { digest } from '../src/runtime/policy.js';

function database(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-pi-scope-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'evaluation.sqlite');
}

const source = note.materials[0]!;
const other = { name: 'annotation.txt', text: '合成附注乙的独有标记' };
const versionA = digest([source.name, source.text]);
const versionB = digest([other.name, other.text]);

for (const purpose of ['semantic', 'review'] as const) {
  for (const revoke of [false, true]) {
    test('T25 T48 Pi auxiliary text inherits every main source / ' + purpose + (revoke ? ' / revoked' : ' / allowed'), async t => {
      const main: string[] = [];
      const auxiliary: { purpose: string; body: string; attachments: string[] }[] = [];
      let last = '';
      const report = await runNote(database(t), 'no-candidate', {
        task: { ...note, materials: [source, other] }, config: { semantic: purpose === 'semantic' },
        onReady({ calls }) {
          if (revoke) calls.book.revoke(calls.binding.job, purpose, versionB);
        },
        supplier({ request, context }) {
          if (request.purpose !== 'main') {
            auxiliary.push({ purpose: request.purpose, body: JSON.stringify(context.messages),
              attachments: request.manifest.flatMap(i => i.category === 'attachment' ? i.versions ?? [] : []) });
            if (purpose === 'review') return answer(JSON.stringify({
              verdict: 'unsupported', citations: [], basis: '第一份材料不足以核实附注',
            }));
            const packet = JSON.parse(String(context.messages[0]!.content));
            return answer(JSON.stringify({ answers: [{ text: '仅复述本条通知', citations: [packet.slices[0]] }] }));
          }
          main.push(JSON.stringify(context.messages));
          if (main.length === 1) {
            // The Solver can read both attachments. Its generated text still
            // contains B when it chooses only A as the query or citation.
            return tool('ask_memory', purpose === 'semantic' ?
              { version: versionA, query: '如何理解' + other.text, semantic: true } :
              { version: versionA, query: '确认改用' });
          }
          last = lastTool(context);
          if (purpose === 'review' && main.length === 2) return tool('propose_note', {
            kind: 'note', topic: '附注', assertion: other.text, citations: JSON.parse(last).slices, verify: true,
          });
          return answer('结束');
        },
      });
      assert.ok(!report.blind && report.execution !== 'unknown');
      assert.equal(report.cleanup, 'released');
      assert.equal(report.outcome, 'unsolved');
      assert.equal(main.length, purpose === 'semantic' ? 2 : 3);
      assert.ok(main[0]!.includes(other.text) && main[0]!.includes('确认改用'));
      assert.deepEqual(auxiliary.map(p => p.purpose), revoke ? [] : [purpose]);
      assert.equal(report.usage.requests, main.length + auxiliary.length);
      if (!revoke) {
        assert.ok(auxiliary[0]!.body.includes(other.text));
        assert.deepEqual(new Set(auxiliary[0]!.attachments), new Set([versionA, versionB]));
      }
      const result = JSON.parse(last);
      if (purpose === 'review') {
        assert.equal(result.status, 'inferred');
        assert.equal(report.usage.memoryReviews, +!revoke);
      } else if (revoke) {
        assert.ok(result.limitation);
        assert.equal(result.answers, undefined);
        assert.ok(result.slices.length > 0);
      } else {
        assert.equal(result.answers[0].text, '仅复述本条通知');
      }
    });
  }
}

for (const mode of ['unchanged', 'expired', 'contested'] as const) {
  test('T05 T39 Pi revalidates assistant history derived only from a previous brief / ' + mode, async t => {
    const echo = '合成中间观察的独有短句';
    let clock = Date.now() - 2_000;
    let entryId = '';
    let stillValid: boolean | undefined;
    const messages: string[] = [];
    const report = await runNote(database(t), 'no-candidate', {
      now: () => clock,
      onReady({ memory, trialId }) {
        // Seed a settled, short-lived observation. Its text is absent from
        // the original files and no tool result in the Pi history supplies it.
        const { branchId, runId } = memory.options;
        const snapshot = toSnapshot({
          runId, agentSessionId: branchId, position: 'before-main', role: 'main',
          toolCallId: 'synthetic-transform', toolName: 'transform', status: 'settled',
          arguments: { kind: 'json', value: { name: source.name } },
          result: { effect: 'none', outcome: { status: 'success', content: [{ type: 'text', text: echo }] } },
        }, ['result']);
        const record = memory.store.putSnapshot({ trialId, branchId }, snapshot, {
          retainUntil: clock + 1_000,
          material: { name: source.name, version: versionA, versions: [versionA], authorization: 'synthetic' },
        });
        entryId = memory.store.observe(trialId, { traceId: record.traceId, version: record.version,
          field: 'result', start: 0, end: Buffer.byteLength(echo), quote: echo }).id;
      },
      onBoundary({ memory, trialId }) {
        if (mode === 'expired') {
          clock += 1_000;
          memory.store.purgeExpired(trialId);
        }
        if (mode === 'contested') memory.store.contest(trialId, entryId, { by: 'fixture', reason: '撤销' });
        stillValid = !!memory.store.entry(memory.reader, 'query', entryId);
      },
      supplier({ context }) {
        messages.push(JSON.stringify(context.messages));
        if (messages.length === 1) return { reply: fauxAssistantMessage([
          fauxText('转述' + echo), fauxToolCall('ask_memory', { query: '无关问题无命中' }),
        ], { stopReason: 'toolUse' }) };
        return answer('结束');
      },
    });
    assert.ok(!report.blind && report.execution !== 'unknown');
    assert.equal(report.outcome, 'unsolved');
    assert.equal(report.cleanup, 'released');
    assert.equal(report.usage.requests, 2);
    assert.equal(report.execution.cleanRooms, 0);
    assert.equal(stillValid, mode === 'unchanged');
    assert.equal(messages.length, 2);
    assert.ok(messages[0]!.includes(echo));
    assert.equal(messages[1]!.includes(echo), mode === 'unchanged');
    if (mode !== 'unchanged') assert.match(messages[1]!, /撤销/);
  });
}
