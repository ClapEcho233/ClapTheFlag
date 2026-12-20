import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import type { SettledToolExecution } from '../src/evidence/capture.js';
import {
  withinCapture, HOST_PLACEHOLDER, MODE_PLACEHOLDER, redactForArchive, toSnapshot, type Retention,
} from '../src/evidence/capture.js';
import { lab, NOTE, settled, TRIAL } from './evidence-lab.js';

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

test('T17 a settled action captures permitted fields only, redacts credentials and never keeps candidates', () => {
  const snapshots = records.flatMap(record => withinCapture(record, () => true, retention, read => {
    const snapshot = read('run-1', 'session-1', record.toolCallId);
    return snapshot ? [snapshot] : [];
  }));
  const byCall = new Map(snapshots.map(s => [s.callId, s]));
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
  assert.ok(!JSON.stringify(snapshots).includes(candidate));
  // Even a policy that names arguments cannot retain the candidate.
  const forced = toSnapshot(records[4]!, ['arguments', 'result']);
  assert.equal(forced.fields.arguments.state, 'missing');
});

test('T17 no cross-execution, expired, cancelled or missing live handle', () => {
  let active = true;
  const read = withinCapture(records[0], () => active, retention, get => {
    assert.equal(get('wrong', 'session-1', 'c-note'), null);
    assert.equal(get('run-1', 'wrong', 'c-note'), null);
    assert.equal(get('run-1', 'session-1', 'other'), null);
    assert.ok(get('run-1', 'session-1', 'c-note'));
    active = false;
    assert.equal(get('run-1', 'session-1', 'c-note'), null);
    return get;
  });
  active = true;
  assert.equal(read('run-1', 'session-1', 'c-note'), null);
  withinCapture(undefined, () => true, retention, get => assert.equal(get('run-1', 'session-1', 'c-note'), null));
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
  assert.deepEqual(imports.sort(), ['node:crypto']);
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

  const invalid = [-1, -100, 0.5, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1];
  for (const bad of invalid) {
    assert.throws(() => toSnapshot(records[0]!, ['result'], bad), RangeError);
    assert.throws(() => toSnapshot(records[0]!, [], bad), RangeError);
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

  const l = lab(t);
  const stored = l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, snap);
  assert.deepEqual(
    l.store.readTrace(l.solver, 'query', { traceId: stored.traceId, version: stored.version, field: 'arguments' }),
    { status: 'missing', reason: 'arguments_value_missing' },
  );
});

test('draft storage is branch private and excluded from capture even under broad retention',async()=>{
  const {Drafts}=await import('../src/runtime/drafts.js');
  const {parseSnapshot}=await import('../src/evidence/traces.js');
  const d=new Drafts();
  const record=settled('draft','ctf_draft',{action:'save',candidate},candidate);
  const snapshot=toSnapshot(record,['arguments','result']);
  assert.doesNotMatch(JSON.stringify(snapshot),/synthetic-candidate/);
  assert.doesNotThrow(()=>parseSnapshot(snapshot));
  const unsafe=toSnapshot(settled('plain','ordinary',{},candidate),['result']);
  assert.throws(()=>parseSnapshot({...snapshot,fields:{...snapshot.fields,result:unsafe.fields.result}}));
  const saved=d.execute({action:'save',candidate,basis:'contains '+candidate,doubts:'token="secret-note"'});
  const draftId=Reflect.get(saved,'draftId');
  assert.ok(draftId);
  const note=JSON.stringify(d.execute({action:'read',draftId}));
  assert.ok(!note.includes(candidate)&&!note.includes('secret-note'));
  assert.equal(d.execute({action:'discard',draftId}).status,'discarded');
  assert.equal(d.resolve(draftId),undefined);
  assert.equal(d.execute({action:'save',candidate:'a'.repeat(65536)}).status,'draft_storage_full');
  assert.equal(d.execute({action:'save',candidate:'abc',basis:'例'.repeat(667)}).status,'invalid_draft');
  for(let i=0;i<60;i++) d.execute({action:'save',candidate:String(i)});
  const a=d.execute({action:'list'});
  const b=d.execute({action:'list',offset:Reflect.get(a,'next')});
  assert.equal(new Set([...Reflect.get(a,'ids'),...Reflect.get(b,'ids')]).size,60);
  d[Symbol.dispose]();
  assert.equal(d.resolve(Reflect.get(a,'ids')[0]),undefined);
});
