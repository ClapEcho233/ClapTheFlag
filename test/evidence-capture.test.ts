import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import type { SaturnPluginRegistrarV1, SettledToolExecution } from '@saturn-universe/plugin-sdk';
import {
  captureSnapshots, HOST_PLACEHOLDER, MODE_PLACEHOLDER, redactForArchive, toSnapshot, type Retention,
} from '../src/evidence/capture.js';
import { lab, NOTE, settled, TRIAL } from './evidence-lab.js';

type RunId = SettledToolExecution['runId'];
type SessionId = SettledToolExecution['agentSessionId'];
type Api = Pick<SaturnPluginRegistrarV1, 'queryToolExecutions'>;
const runId = 'run-1' as RunId;
const agentSessionId = 'session-1' as SessionId;
const candidate = 'synthetic-candidate-not-public';
const retention: Retention = { read_note: ['arguments', 'result'], list_dir: ['result'], ctf_submit: ['result'] };
const records = [
  settled('c-note', 'read_note', { path: 'note.txt' }, NOTE),
  settled('c-secret', 'read_note', { path: 'env.txt' }, 'api_key: synthetic-value-123\n会议备注'),
  settled('c-host', 'read_note', { path: 'host.txt' }, 'token=[REDACTED] 已由宿主脱敏'),
  settled('c-dir', 'list_dir', { path: 'private-dir' }, 'a.txt'),
  settled('c-submit', 'ctf_submit', { candidate }, 'submitted'),
  settled('c-shell', 'shell', { cmd: 'ls' }, 'not retained at all'),
  settled('c-other-run', 'read_note', { path: 'x' }, 'other run', { runId: 'run-2', agentSessionId: 'session-1' }),
];

// Mimics the Host scope check: queries succeed only inside an open callback for that Run.
function fakeHost() {
  let open: string | null = null;
  let calls = 0;
  const api: Api = {
    async queryToolExecutions(query) {
      calls++;
      if (open === null || query?.runId !== open) {
        throw Object.assign(new Error('Plugin run scope required'), { code: 'PLUGIN_RUN_SCOPE_REQUIRED' });
      }
      return { records };
    },
  };
  return {
    api,
    get calls() { return calls; },
    async callback<T>(run: string, fn: () => Promise<T>) {
      open = run;
      try { return await fn(); } finally { open = null; }
    },
  };
}

const scope = (signal = new AbortController().signal) => ({ runId, agentSessionId, signal });

test('T17 the current callback captures permitted fields only, redacts credentials and never keeps candidates', async () => {
  const host = fakeHost();
  const result = await host.callback(runId, () => captureSnapshots(host.api, scope(), retention));
  assert.equal(result.status, 'captured');
  if (result.status !== 'captured') return;
  const byCall = new Map(result.snapshots.map(s => [s.callId, s]));
  assert.deepEqual([...byCall.keys()], ['c-note', 'c-secret', 'c-host', 'c-dir', 'c-submit']);
  const note = byCall.get('c-note')!;
  assert.deepEqual(note.fields.result.state === 'stored' && note.fields.result.text, NOTE);
  assert.deepEqual(note.fields.arguments.state === 'stored' && note.fields.arguments.text, '{"path":"note.txt"}');
  assert.equal(note.durationMs, null);
  const secret = byCall.get('c-secret')!.fields.result;
  assert.ok(secret.state === 'stored' && secret.text === `api_key: ${MODE_PLACEHOLDER}\n会议备注` && secret.modeRedactions === 1);
  const masked = byCall.get('c-host')!.fields.result;
  assert.ok(masked.state === 'stored' && masked.text === 'token=[REDACTED] 已由宿主脱敏');
  assert.ok(masked.hostRedacted && masked.modeRedactions === 0);
  assert.deepEqual(byCall.get('c-dir')!.fields.arguments, { state: 'missing', reason: 'not_permitted_by_retention' });
  const submit = byCall.get('c-submit')!;
  assert.deepEqual(submit.fields.arguments, { state: 'missing', reason: 'candidate_plaintext_never_retained' });
  assert.ok(!JSON.stringify(result).includes(candidate));
  // Even a policy that names arguments cannot retain the candidate.
  const forced = toSnapshot(records[4]!, ['arguments', 'result']);
  assert.equal(forced.fields.arguments.state, 'missing');
});

test('T17 cross-run, ended callback, cancellation and a missing API yield no snapshot at all', async () => {
  const host = fakeHost();
  const cross = await host.callback(runId, () =>
    captureSnapshots(host.api, { ...scope(), targetRunId: 'run-2' as RunId }, retention));
  assert.deepEqual(cross, { status: 'unavailable', reason: 'cross_run' });
  assert.equal(host.calls, 0);
  assert.deepEqual(await captureSnapshots(host.api, scope(), retention), { status: 'unavailable', reason: 'host_refused' });
  assert.deepEqual(await host.callback(runId, () => captureSnapshots(host.api, scope(AbortSignal.abort()), retention)),
    { status: 'unavailable', reason: 'cancelled' });
  const controller = new AbortController();
  const hanging: Api = { queryToolExecutions: () => new Promise(() => {}) };
  const pending = captureSnapshots(hanging, scope(controller.signal), retention);
  controller.abort();
  assert.deepEqual(await pending, { status: 'unavailable', reason: 'cancelled' });
  assert.deepEqual(await captureSnapshots({}, scope(), retention), { status: 'unavailable', reason: 'query_api_missing' });
});

test('T17 the store trusts bindings, not payloads, keeps every version and stores Host redaction as received', t => {
  const l = lab(t);
  const snapshot = toSnapshot(records[2]!, ['arguments', 'result']);
  const first = l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, snapshot);
  assert.deepEqual(l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, structuredClone(snapshot)), { ...first, fresh: false });
  const changed = toSnapshot(settled('c-host', 'read_note', { path: 'host.txt' }, 'second capture'), ['arguments', 'result']);
  const second = l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, changed);
  assert.deepEqual([second.traceId, second.version, second.fresh], [first.traceId, 2, true]);
  const v1 = l.store.readTrace(l.solver, 'query', { traceId: first.traceId, version: 1, field: 'result' });
  assert.ok(v1.status === 'ok' && v1.text === 'token=[REDACTED] 已由宿主脱敏' && v1.hostRedacted);
  const trace = l.store.trace(l.solver, 'query', first.traceId, 1)!;
  assert.deepEqual([trace.jobId, trace.workerId, trace.branchId, trace.workspace, trace.durationMs, trace.exit],
    ['job-notes', 'w1', 'b1', 'ws-1', null, 'success']);
  assert.ok(trace.risk.hostRedacted && !trace.risk.tainted && /^[0-9a-f]{64}$/.test(trace.digest));

  const elsewhere = toSnapshot(settled('c-x', 'read_note', {}, 'x', { runId: 'run-9', agentSessionId: 'session-9' }), ['result']);
  assert.throws(() => l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, elsewhere), /not bound/);
  assert.throws(() => l.store.putSnapshot({ trialId: TRIAL, branchId: 'nope' }, snapshot), /Unknown branch/);
  const forged = structuredClone(snapshot);
  if (forged.fields.result.state === 'stored') forged.fields.result.text = 'token=hunter2';
  assert.throws(() => l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, forged), /Invalid snapshot field/);
  const leaking = toSnapshot(records[0]!, ['arguments', 'result']);
  assert.throws(() => l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, { ...leaking, toolName: 'ctf_submit' }), /Candidate/);
  assert.throws(() => l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, { ...snapshot, extra: 1 }), /Invalid snapshot/);
});

test('T17 the capture module depends on no evidence store', () => {
  const source = readFileSync(new URL('../src/evidence/capture.js', import.meta.url), 'utf8');
  const imports = [...source.matchAll(/from '([^']+)'/g)].map(m => m[1]);
  assert.deepEqual(imports.sort(), ['../records.js', 'node:crypto']);
});

test('T17 captureSnapshots pages through all 3 pages (105 records) with limit 50 and deduplicates by toolCallId', async () => {
  type Position = SettledToolExecution['position'];
  const queries: Array<{ after?: Position; limit?: number }> = [];
  const make = (pos: number, id: string) => ({
    ...settled(id, 'read_note', { n: pos }, `line-${pos}`),
    position: String(pos) as Position,
  });
  // 105 raw records across 3 pages (50 + 50 + 5) with 5 duplicates spanning page boundaries.
  const page1 = Array.from({ length: 50 }, (_, i) => make(i + 1, `c-${i + 1}`));
  const page2 = [
    make(51, 'c-1'),
    make(52, 'c-50'),
    ...Array.from({ length: 48 }, (_, i) => make(i + 53, `c-${i + 51}`)),
  ];
  const page3 = [
    make(101, 'c-51'),
    make(102, 'c-98'),
    make(103, 'c-99'),
    make(104, 'c-100'),
    make(105, 'c-99'),
  ];
  const pages = [
    { records: page1, nextAfter: '50' as Position },
    { records: page2, nextAfter: '100' as Position },
    { records: page3 },
  ];
  const api: Api = {
    async queryToolExecutions(query) {
      queries.push({
        ...(query?.after === undefined ? {} : { after: query.after }),
        ...(query?.limit === undefined ? {} : { limit: query.limit }),
      });
      const index = query?.after === undefined ? 0 : query.after === '50' ? 1 : 2;
      return pages[index]!;
    },
  };
  const result = await captureSnapshots(api, scope(), retention);
  assert.equal(result.status, 'captured');
  if (result.status !== 'captured') return;
  assert.equal(result.snapshots.length, 100);
  assert.deepEqual(result.snapshots.map(s => s.callId), Array.from({ length: 100 }, (_, i) => `c-${i + 1}`));
  // First seen record wins on duplicate toolCallId.
  const first = result.snapshots[0]!.fields.result;
  assert.ok(first.state === 'stored' && first.text === 'line-1');
  assert.deepEqual(queries, [
    { limit: 50 },
    { after: '50' as Position, limit: 50 },
    { after: '100' as Position, limit: 50 },
  ]);
});

test('T17 mid-pagination failure or abort yields unavailable with zero partial snapshots', async () => {
  type Position = SettledToolExecution['position'];
  const page1 = { records: [settled('c-1', 'read_note', { p: 1 }, 'ok')], nextAfter: '1' as Position };
  let calls = 0;
  const failing: Api = {
    async queryToolExecutions(query) {
      calls++;
      if (query?.after === undefined) return page1;
      throw new Error('Host page 2 failed');
    },
  };
  assert.deepEqual(await captureSnapshots(failing, scope(), retention), { status: 'unavailable', reason: 'host_refused' });
  assert.equal(calls, 2);

  // Signal aborted after page 1 finishes: page 2 is never queried and no partial snapshots escape.
  const controller = new AbortController();
  let abortCalls = 0;
  const aborting: Api = {
    async queryToolExecutions() {
      abortCalls++;
      controller.abort();
      return page1;
    },
  };
  assert.deepEqual(await captureSnapshots(aborting, scope(controller.signal), retention),
    { status: 'unavailable', reason: 'cancelled' });
  assert.equal(abortCalls, 1);

  // Signal aborted while page 2 is in flight: returns cancelled immediately with no partial snapshots.
  const mid = new AbortController();
  const inFlight: Api = {
    queryToolExecutions(query) {
      if (query?.after === undefined) return Promise.resolve(page1);
      mid.abort();
      return new Promise(() => {});
    },
  };
  assert.deepEqual(await captureSnapshots(inFlight, scope(mid.signal), retention),
    { status: 'unavailable', reason: 'cancelled' });

  // Cyclic nextAfter fails cleanly instead of looping forever or returning partial results.
  let cycleCalls = 0;
  const cyclic: Api = {
    async queryToolExecutions() {
      cycleCalls++;
      return page1;
    },
  };
  assert.deepEqual(await captureSnapshots(cyclic, scope(), retention), { status: 'unavailable', reason: 'host_refused' });
  assert.equal(cycleCalls, 2);
});

test('T17 redaction blocks bracket, case-insensitive auth and escaped-JSON bypasses while preserving exact placeholders and UTF-8 truncation', () => {
  // 1. Bracket-prefixed credentials and escaped quoted pairs are redacted; exact Host and Mode placeholders are untouched.
  const bracketed = redactForArchive(
    `password=[secret] token=[REDACTED]extra passwd="a\\"b_secret" secret="${HOST_PLACEHOLDER}" passwd='${HOST_PLACEHOLDER}' api_key=${HOST_PLACEHOLDER} private_key=${MODE_PLACEHOLDER}`,
  );
  assert.equal(
    bracketed.text,
    `password=${MODE_PLACEHOLDER} token=${MODE_PLACEHOLDER} passwd=${MODE_PLACEHOLDER} secret="${HOST_PLACEHOLDER}" passwd='${HOST_PLACEHOLDER}' api_key=${HOST_PLACEHOLDER} private_key=${MODE_PLACEHOLDER}`,
  );
  assert.equal(bracketed.count, 3);
  assert.ok(!bracketed.text.includes('secret]') && !bracketed.text.includes('extra') && !bracketed.text.includes('b_secret'));
  assert.deepEqual(redactForArchive(bracketed.text), { text: bracketed.text, count: 0 });

  // 2. Case-insensitive Bearer/Basic schemes, including bracketed tokens, while skipping exact placeholders.
  const auth = redactForArchive(
    `bearer my_secret_token_123\nBASIC dXNlcjpwYXNz\nBearer [secret]\nbearer ${HOST_PLACEHOLDER}\nBearer ${MODE_PLACEHOLDER}\nbearer ${HOST_PLACEHOLDER}leak`,
  );
  assert.equal(
    auth.text,
    `bearer ${MODE_PLACEHOLDER}\nBASIC ${MODE_PLACEHOLDER}\nBearer ${MODE_PLACEHOLDER}\nbearer ${HOST_PLACEHOLDER}\nBearer ${MODE_PLACEHOLDER}\nbearer ${MODE_PLACEHOLDER}`,
  );
  assert.equal(auth.count, 4);
  assert.ok(!auth.text.includes('my_secret_token_123') && !auth.text.includes('dXNlcjpwYXNz') && !auth.text.includes('leak'));

  // 3. JSON strings with escaped quotes and escaped backslashes do not leak trailing segments or eat sibling fields.
  const jsonInput =
    `{"api_key":"a\\"b_secret","secret":"[secret]","password":"a\\\\","token":"a\\\\\\"tail","private_key":"${HOST_PLACEHOLDER}","passwd":"${MODE_PLACEHOLDER}","preserved":"safe"}`;
  const json = redactForArchive(jsonInput);
  assert.equal(
    json.text,
    `{"api_key":"${MODE_PLACEHOLDER}","secret":"${MODE_PLACEHOLDER}","password":"${MODE_PLACEHOLDER}","token":"${MODE_PLACEHOLDER}","private_key":"${HOST_PLACEHOLDER}","passwd":"${MODE_PLACEHOLDER}","preserved":"safe"}`,
  );
  assert.equal(json.count, 4);
  assert.ok(!json.text.includes('b_secret') && !json.text.includes('tail'));
  assert.deepEqual(JSON.parse(json.text), {
    api_key: MODE_PLACEHOLDER, secret: MODE_PLACEHOLDER, password: MODE_PLACEHOLDER,
    token: MODE_PLACEHOLDER, private_key: HOST_PLACEHOLDER, passwd: MODE_PLACEHOLDER, preserved: 'safe',
  });

  // Exact Host/Mode placeholders in JSON are not re-redacted or miscounted; Host redaction marker is recorded as received.
  const hostOnly = toSnapshot(
    settled('c-host-json', 'read_note', { api_key: HOST_PLACEHOLDER, token: MODE_PLACEHOLDER }, `bearer ${HOST_PLACEHOLDER}`),
    ['arguments', 'result'],
  );
  assert.ok(hostOnly.fields.arguments.state === 'stored' && hostOnly.fields.arguments.hostRedacted && hostOnly.fields.arguments.modeRedactions === 0);
  assert.ok(hostOnly.fields.result.state === 'stored' && hostOnly.fields.result.hostRedacted && hostOnly.fields.result.modeRedactions === 0);

  // Multi-byte UTF-8 truncation (3-byte CJK and 4-byte emoji) never splits a code point and runs after redaction.
  const utf8 = toSnapshot(settled('c-utf8', 'read_note', { api_key: 'a"b_secret' }, '你好😀世界'), ['arguments', 'result'], 8);
  assert.ok(utf8.fields.result.state === 'stored');
  if (utf8.fields.result.state === 'stored') {
    // '你'(3) + '好'(3) = 6 bytes; '😀'(4) would need 10 bytes > 8, so cleanly cut at 6 bytes.
    assert.equal(utf8.fields.result.text, '你好');
    assert.equal(utf8.fields.result.bytes, 6);
    assert.equal(utf8.fields.result.sourceBytes, 16);
    assert.equal(utf8.fields.result.truncated, true);
    assert.ok(!utf8.fields.result.text.includes('\uFFFD'));
  }
  assert.ok(utf8.fields.arguments.state === 'stored' && !utf8.fields.arguments.text.includes('b_secret') && utf8.fields.arguments.modeRedactions === 1);
  // Truncation budget smaller than the first multi-byte code point yields empty valid UTF-8.
  const tinyUtf8 = toSnapshot(settled('c-tiny', 'read_note', {}, '你好'), ['result'], 2);
  assert.ok(tinyUtf8.fields.result.state === 'stored' && tinyUtf8.fields.result.text === '' && tinyUtf8.fields.result.truncated);
  const redactBeforeCut = toSnapshot(settled('c-cut', 'read_note', {}, 'password=[secret] trailing'), ['result'], 14);
  assert.ok(redactBeforeCut.fields.result.state === 'stored');
  if (redactBeforeCut.fields.result.state === 'stored') {
    assert.equal(redactBeforeCut.fields.result.truncated, true);
    assert.equal(redactBeforeCut.fields.result.modeRedactions, 1);
    assert.ok(!redactBeforeCut.fields.result.text.includes('secret'));
  }
});

test('T17 maxFieldBytes accepts 0 as empty truncated text and rejects negative, fractional and non-safe values', async () => {
  const zero = toSnapshot(settled('c-zero', 'read_note', { path: 'a.txt' }, '内容'), ['arguments', 'result'], 0);
  for (const field of [zero.fields.arguments, zero.fields.result]) {
    assert.ok(field.state === 'stored');
    if (field.state === 'stored') {
      assert.equal(field.text, '');
      assert.equal(field.bytes, 0);
      assert.equal(field.truncated, true);
      assert.ok(field.sourceBytes > 0);
    }
  }
  const emptyZero = toSnapshot(settled('c-empty', 'read_note', {}, ''), ['result'], 0);
  assert.ok(emptyZero.fields.result.state === 'stored' && emptyZero.fields.result.text === '' && !emptyZero.fields.result.truncated);

  const host = fakeHost();
  const capturedZero = await host.callback(runId, () => captureSnapshots(host.api, scope(), retention, { maxFieldBytes: 0 }));
  assert.equal(capturedZero.status, 'captured');
  if (capturedZero.status === 'captured') {
    const first = capturedZero.snapshots[0]!.fields.result;
    assert.ok(first.state === 'stored' && first.text === '' && first.bytes === 0 && first.truncated);
  }

  const invalid = [-1, -100, 0.5, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1];
  for (const bad of invalid) {
    assert.throws(() => toSnapshot(records[0]!, ['result'], bad), RangeError);
    assert.throws(() => toSnapshot(records[0]!, [], bad), RangeError);
    const before = host.calls;
    await assert.rejects(
      host.callback(runId, () => captureSnapshots(host.api, scope(), retention, { maxFieldBytes: bad })),
      RangeError,
    );
    assert.equal(host.calls, before, 'invalid maxFieldBytes must be rejected before querying Host');
  }
});

test('T17 arguments with kind json and value undefined become a missing field instead of throwing or host_refused', async t => {
  const missingVal = settled('c-undef', 'read_note', undefined, 'still captured');
  const snap = toSnapshot(missingVal, ['arguments', 'result']);
  assert.deepEqual(snap.fields.arguments, { state: 'missing', reason: 'arguments_value_missing' });
  assert.ok(snap.fields.result.state === 'stored' && snap.fields.result.text === 'still captured');

  // Distinguishes kind: 'invalid' from kind: 'json' with undefined value, and keeps falsy JSON values stored.
  const invalidKind = { ...missingVal, arguments: { kind: 'invalid' } } as unknown as SettledToolExecution;
  assert.deepEqual(toSnapshot(invalidKind, ['arguments']).fields.arguments,
    { state: 'missing', reason: 'host_reported_invalid_arguments' });
  for (const falsy of [null, 0, false, '']) {
    const s = toSnapshot(settled('c-falsy', 'read_note', falsy, 'ok'), ['arguments']);
    assert.ok(s.fields.arguments.state === 'stored' && s.fields.arguments.text === JSON.stringify(falsy));
  }

  // captureSnapshots succeeds (never misclassified as host_refused) and EvidenceStore accepts the snapshot.
  const api: Api = { async queryToolExecutions() { return { records: [missingVal] }; } };
  const captured = await captureSnapshots(api, scope(), retention);
  assert.equal(captured.status, 'captured');
  if (captured.status !== 'captured') return;
  assert.deepEqual(captured.snapshots[0]!.fields.arguments, { state: 'missing', reason: 'arguments_value_missing' });
  const l = lab(t);
  const stored = l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, captured.snapshots[0]!);
  assert.deepEqual(
    l.store.readTrace(l.solver, 'query', { traceId: stored.traceId, version: stored.version, field: 'arguments' }),
    { status: 'missing', reason: 'arguments_value_missing' },
  );
});
