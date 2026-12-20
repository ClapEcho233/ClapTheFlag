import { statusMessage, type Progress } from '../src/provider/study.js';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { traceReport } from '../src/offline/trace-report.js';
import { digest } from '../src/runtime/policy.js';

const privateText = '<script>private-cross-check</script>';
function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-trace-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const trial = 'aaaaaaa1-1111-4111-8111-111111111111';
  const first = { model: 'deepseek-flash', messages: [{ content: privateText }] };
  const payload = digest(first);
  const plan = { model: first.model, currency: 'CNY', route: 'flash', capMicros: 5000 };
  const preview = { ...plan, payload, seconds: 30, memoryAgent: true, intentView: true,
    practiceOnly: true, externalSubmission: false, id: privateText,
    price: { input: 2, cacheRead: 1, cacheWrite: 2, output: 4, unit: 1 } };
  const memory = { enabled: true, intentView: true, briefs: 0, reviews: 1, reviewsApplied: 0, pendingReviews: 0,
    entries: { observed: 1 }, intents: {}, outstandingInferences: 0 };
  const usage = { input: 1, cacheRead: 100, cacheWrite: 0, output: 2 };
  const observations = [
    { purpose: 'main', status: 200, complete: true, briefBytes: 0, elapsedMs: 130, tools: ['run_command', privateText] },
    { purpose: 'review', status: 200, fault: 'response_limit', briefBytes: 0, elapsedMs: 13,
      reviewTrigger: 'conflict', responseBytes: 4001, sseEvents: 18, error: privateText },
  ];
  const billing = [
    { purpose: 'main', status: 'settled', usage, micros: 110 },
    { purpose: 'review', status: 'pending_reconciliation', micros: null },
  ];
  const command = { command: 'python3', bytes: 100, codeBytes: 30, reason: null, exit: 1 };
  const result = { ...plan, memory, trialId: trial, commands: [command], requests: 2, rounds: 1, rooms: 0,
    heldMicros: 500, pending: 1, billing, observations, outcome: privateText, cleanup: privateText };
  const trace = { trial, memory, verifiedFirstPayload: payload, elapsedMs: 210, receiptCount: 0,
    amountKnownMicros: 110, pendingMicros: 500, timeline: observations.map((modelResponse, i) => ({
      round: 1, offsetMs: 150 * i, request: 'call' + i, payload, purpose: modelResponse.purpose, upperMicros: 500,
      outputLimit: 20, modelResponse, accounting: billing[i], description: privateText,
      tool: i === 0 ? { ...command, durationMs: 15, imports: [privateText] } : null,
    })) };
  const render = () => {
    for (const [name, value] of Object.entries({ 'first-request': first, preview, result, timeline: trace })) {
      writeFileSync(join(dir, name + '.json'), JSON.stringify(value));
    }
    return traceReport(dir);
  };
  return { dir, render, trace, first, result, preview };
}

test('practice trace separates held funds from costs and emits no raw fields or active content', t => {
  const html = fixture(t).render();
  assert.doesNotMatch(html, /private-cross-check|<script|https?:/);
  for (const field of ['0.000110', '待对账占用 0.000500', '审校 · 冲突', 'response_limit', '4,001 / 18',
    '1 次失败', '缓存读 100', '未知 / 20', '实付未知']) assert.ok(html.includes(field), field);
});

test('practice trace rejects mismatched trial, payload, duplicate request, cost, hold, command and counter', t => {
  const { render, trace, first, result } = fixture(t);
  for (const [obj, field, bad] of [
    [result, 'trialId', 'different'], [first, 'model', 'different'], [trace.timeline[1]!, 'request', 'call0'],
    [result.billing[0]!, 'micros', 111], [trace, 'pendingMicros', 499], [result.commands[0]!, 'exit', 0],
    [trace.timeline[0]!, 'round', privateText],
  ] as const) {
    const old = Reflect.get(obj, field);
    Reflect.set(obj, field, bad);
    assert.throws(render);
    Reflect.set(obj, field, old);
  }
  assert.doesNotThrow(render);
});

test('practice trace errors do not disclose JSON fragments', t => {
  const { render, dir } = fixture(t);
  render();
  writeFileSync(join(dir, 'first-request.json'), privateText);
  assert.throws(() => traceReport(dir), /^Error: 无法读取 first-request.json$/);
});

test('trace shows only checked output page offsets, never page content', t => {
  const { result, render } = fixture(t);
  const page = { index: 0, start: 40, end: 90, bytes: 100, text: privateText };
  Object.assign(result.observations[0]!, { outputPages: [page] });
  const html = render();
  assert.ok(html.includes('省略 [40, 90)'));
  assert.ok(!html.includes(privateText));
  page.end = 101;
  assert.throws(render);
});

test('practice trace reports only the validated number of exact folds', t => {
  const { result, render } = fixture(t);
  const page = { index: 1, folds: 2, bytes: 4096, parts: [privateText] };
  Object.assign(result.observations[0]!, { outputPages: [page] });
  const html = render();
  assert.ok(html.includes('无损折叠 2 段') && !html.includes(privateText));
  page.folds = -1;
  assert.throws(render);
});

test('W09 offline work tools are recognized but arbitrary paths and file data never render', t => {
  const { result, render } = fixture(t);
  const names = ['list_files', 'read_file', 'write_file', 'edit_file', 'delete_file'];
  Object.assign(result.observations[0]!, { tools: names, files: [{ path: privateText, text: privateText }] });
  const html = render();
  assert.ok(names.every(n => html.includes(n)) && !html.includes(privateText));
});

test('W01 report separates command status, skipped executions and publication limits', t => {
  for (const skipped of [false, true]) {
    const { render, trace, result } = fixture(t);
    const fields = { publication: skipped ? 'not_executed' : 'not_committed', publicationReason: 'history_limit',
      exit: skipped ? null : 0 };
    Object.assign(result.commands[0]!, fields);
    Object.assign(trace.timeline[0]!.tool!, fields);
    const html = render();
    assert.ok(html.includes('history_limit') && html.includes(fields.publication));
    assert.ok(html.includes(skipped ? '1 次未执行' : '1 次成功'));
    assert.ok(!html.includes(privateText));
  }
});

test('P0 actual first payload binds a decreasing clock without relaxing the template', t => {
  const {first,preview,trace,result,render}=fixture(t);
  const ceiling:Progress={currency:'CNY',availableMicros:5000,secondsLeft:30,cleanRoomsLeft:1,verdict:'unsubmitted'};
  const actual={...ceiling,secondsLeft:29};
  first.messages.push(statusMessage(ceiling));
  Object.assign(first,{max_tokens:20});
  Object.assign(preview,{study:['status'],statusTemplate:ceiling,cleanRoomRetries:1,firstOutput:20,
    maxOutputTokens:20,payload:digest(first)});
  Object.assign(result.observations[0]!,{solverStatus:actual});
  first.messages[1]=statusMessage(actual);
  const seal=()=>{trace.timeline[0]!.payload=trace.verifiedFirstPayload=digest(first);};
  seal();
  assert.doesNotMatch(render(),/private-cross-check/);
  first.messages[0]!.content='different';
  seal();
  assert.throws(render);
});

test('practice trace projects only known protocol codes and checked positions',t=>{
  const {trace,render}=fixture(t);
  const item=trace.timeline[1]!.modelResponse;
  const protocol={stage:privateText,code:'done_arguments',terminalEvent:8,outputIndex:0,
    doneCalls:1,terminalCalls:1,piCalls:1,terminalSubmission:true,extra:privateText};
  Object.assign(item,{fault:'protocol',protocol});
  const html=render();
  assert.match(html,/responses\/done_arguments/);
  assert.match(html,/终态事件 8/);
  assert.match(html,/终态含未交付的候选调用/);
  assert.ok(!html.includes(privateText));
  protocol.code=privateText;
  assert.ok(!render().includes(privateText));
  protocol.code='__proto__';
  assert.match(render(),/未识别的校验项/);
  protocol.code='done_arguments';
  protocol.outputIndex=-1;
  assert.throws(render);
});

test('submission-only status verifies its own immutable limit and initial remaining count',t=>{
  const {first,preview,trace,result,render}=fixture(t);
  const state={submissions:{limit:2,remaining:2,pending:0}};
  first.messages.push(statusMessage(state));
  Object.assign(first,{max_tokens:20});
  Object.assign(preview,{maxSubmissions:2,statusTemplate:state,firstOutput:20,maxOutputTokens:20,payload:digest(first)});
  Object.assign(result.observations[0]!,{solverStatus:state});
  trace.timeline[0]!.payload=trace.verifiedFirstPayload=digest(first);
  assert.doesNotThrow(render);
  Object.assign(preview,{maxSubmissions:1});
  assert.throws(render);
});
