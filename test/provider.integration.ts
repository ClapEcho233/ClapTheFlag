import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, statSync, writeFileSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { Evaluation } from '../src/evaluation.js';
import type { ReviewPackage } from '../src/evidence/review.js';
import type { TraceCitation } from '../src/evidence/traces.js';
import { classify, counters } from '../src/provider/adapter.js';
import { receptionSummary } from '../src/provider/protocol.js';
import { variants } from '../src/provider/output-mode.js';
import { outputAllowance, previewCheck, profile } from '../src/provider/plan.js';
import { runCheck, simulateCheck } from '../src/provider/check.js';
import { Ledger } from '../src/runtime/ledger.js';
import { charge, upperBound } from '../src/runtime/policy.js';

const key = 'synthetic-auth-sentinel';
function root(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-provider-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function stream(model: string, candidate: string, usage: unknown = {
  prompt_tokens: 82, completion_tokens: 13, total_tokens: 95, prompt_tokens_details: { cached_tokens: 20 },
}, done = true, name = 'ctf_submit', args: unknown = { candidate }) {
  const events = [
    { delta: { role: 'assistant', tool_calls: [{ index: 0, id: 'tool-a', type: 'function',
      function: { name, arguments: JSON.stringify(args) } }] }, finish_reason: null },
    { delta: {}, finish_reason: 'tool_calls' },
  ].map(choice => ({ model, id: 'unit', choices: [{ index: 0, ...choice }] }));
  const data = [...events, { model, id: 'unit', usage, choices: [] }];
  return new Response(data.map(chunk => 'data: ' + JSON.stringify(chunk) + '\n\n').join('') +
    (done ? 'data: [DONE]\n\n' : ''), { headers: { 'Content-Type': 'text/event-stream' } });
}

for (const route of ['flash', 'luna'] as const) {
  test('P1 T08 T21 T25 bound Pi diagnostic and signed local receipt / ' + route, async t => {
    const dir = root(t);
    const p = await previewCheck(route);
    assert.equal(readdirSync(dir).length, 0);
    let hits = 0;
    const controller = new AbortController();
    const run = (approval: string) => simulateCheck(dir, route, approval, controller.signal, async (url, init) => {
      hits++;
      assert.equal(String(url), p.url);
      assert.equal(init?.redirect, 'error');
      assert.equal(new Headers(init?.headers).get('Authorization'), 'Bearer ' + key);
      assert.deepEqual(JSON.parse(String(init?.body)), profile(route).body);
      const db = new Ledger(join(dir, 'check-' + p.approval, 'evaluation.sqlite'), Date.now, true);
      try {
        const file = new Evaluation(join(dir, 'check-' + p.approval, 'evaluation.sqlite'), { readOnly: true });
        try {
          const r = file.reports()[0]!;
          assert.ok(!r.blind && r.jobId);
          assert.deepEqual(db.attempts(r.jobId).map(a => [a.stage, a.upper, a.payload]), [['sent', p.reserve, p.payload]]);
        } finally { file.close(); }
      } finally { db.close(); }
      return stream(p.model, route === 'luna' ? 'RPQ' : 'EBDAC');
    });
    await assert.rejects(run('wrong'), /Approval/);
    const result = await run(p.approval);
    assert.equal(result.ok, true, JSON.stringify(result));
    assert.equal(result.realPasses, 0);
    assert.equal(result.currency, p.currency);
    assert.equal(result.requests, 1);
    assert.equal(result.tariffCeilingMicros, route === 'flash' ? 229 : 1);
    assert.deepEqual(result.usage, { input: 62, cacheRead: 20, cacheWrite: 0, output: 13 });
    assert.equal(result.cleanup, 'released');
    assert.equal(result.heldMicros, 0);
    await assert.rejects(run(p.approval), /EEXIST/);
    assert.equal(hits, 1);
    const db = new Evaluation(result.database, { readOnly: true });
    try {
      const r = db.report(result.trialId);
      assert.ok(!r.blind && r.usage.costUsd === null && r.usage.estimateCurrency === p.currency);
    } finally { db.close(); }
    for (const file of readdirSync(dirname(result.database))) {
      assert.ok(!readFileSync(join(dirname(result.database), file)).includes(key));
    }
  });
}

for (const mode of ['rate_limited', 'token_rejected', 'upstream', 'incomplete', 'usage_missing',
  'network', 'model_mismatch', 'wrong_answer', 'aborted', 'quota', 'access_denied'] as const) {
  test('P2 T08 T44 single-use diagnostic never retries / ' + mode, async t => {
    const dir = root(t);
    const controller = new AbortController();
    const p = await previewCheck('luna');
    let hits = 0;
    const result = await simulateCheck(dir, 'luna', p.approval, controller.signal, async () => {
      hits++;
      if (mode === 'aborted') { controller.abort(); throw new Error('abort'); }
      if (mode === 'network') throw new Error(key);
      if (mode === 'model_mismatch') return stream('wrong-model', 'RPQ');
      if (mode === 'incomplete') return stream(p.model, 'RPQ', undefined, false);
      if (mode === 'usage_missing') return stream(p.model, 'RPQ', null);
      if (mode === 'wrong_answer') return stream(p.model, 'PQR');
      const status = { rate_limited: 429, token_rejected: 401, upstream: 503, quota: 402, access_denied: 403 }[mode];
      return Response.json({ message: key }, { status, headers: { 'Retry-After': '3' } });
    });
    assert.equal(hits, 1);
    assert.ok(!result.ok && !result.candidateAccepted && !result.realPasses);
    const archived=localEvents(dirname(result.localTrace.file),result.trialId);
    assert.equal(archived.at(-1).outcome,result.outcome);
    assert.equal(archived.filter(e=>e.type==='request').length,1);
    assert.equal(archived.find(e=>e.type==='response')?.fault,result.observation.fault);
    if (mode === 'wrong_answer') assert.equal(result.outcome, 'unsolved');
    else assert.equal(result.observation.fault, mode);
    if (!['incomplete', 'wrong_answer', 'model_mismatch'].includes(mode)) {
      assert.equal(result.pending, 1);
      assert.equal(result.heldMicros, p.reserve.micros);
    }
    if (mode === 'network' || mode === 'token_rejected') {
      const db = new Evaluation(result.database, { readOnly: true });
      const book = new Ledger(result.database, Date.now, true);
      try {
        const report = db.report(result.trialId);
        assert.ok(!report.blind && report.jobId);
        const requests = book.attempts(report.jobId);
        assert.equal(requests.length, 1);
        const [request] = requests;
        assert.ok(request && !request.submitted && !request.archived);
      } finally { book.close(); db.close(); }
    }
    assert.equal(result.cleanup, 'released');
    assert.ok(!JSON.stringify(result).includes(key));
    assert.ok(!readFileSync(result.database).includes(key));
  });
}

test('T07 T25 missing counters and unsupported routes fail closed', () => {
  assert.throws(() => profile('sol'));
  const u = { prompt_tokens: 24, completion_tokens: 5, total_tokens: 29, prompt_cache_hit_tokens: 4 };
  assert.equal(counters(u).input, 20);
  for (const change of [{ total_tokens: 15 }, { prompt_cache_hit_tokens: 30 },
    { prompt_cache_miss_tokens: 25 }, { prompt_tokens_details: { cached_tokens: 3 } }, { completion_tokens: null }]) {
    assert.throws(() => counters({ ...u, ...change }));
  }
});

function exercise(t: TestContext, input: string | Buffer | null = 'green\nblue\n', expected = 'fixture{pass}', prompt = '核对本地样本。', asset = 'letters.txt') {
  const dir = root(t), directory = 'fixture';
  const sha = (text: string | Buffer) => createHash('sha256').update(text).digest('hex');
  mkdirSync(join(dir, directory, 'private'), { recursive: true });
  writeFileSync(join(dir, directory, 'task.json'), JSON.stringify({ source: 'synthetic', id: 'text', prompt,
    origin: 'local', category: 'practice', index: 'local', ...(input !== null && { asset, sha256: sha(input) }) }));
  if (input !== null) writeFileSync(join(dir, directory, asset), input);
  writeFileSync(join(dir, directory, 'private', 'expected.sha256'), sha(expected), { mode: 0o400 });
  return { directory, root: dir, capMicros: 500000 };
}

test('T31 standalone enrollment links normalized large text locally and preserves its existing family',async t=>{
  const raw='e\u0301\r\n'.repeat(16_384);
  const practice=exercise(t,raw), preview=await previewCheck('flash',practice);
  assert.ok('sha256' in preview);
  assert.equal(preview.sha256,createHash('sha256').update(raw).digest('hex'));
  const normalized=payloadDigest(['material',payloadDigest('é\n'.repeat(16_384))]);
  const descriptor=JSON.stringify({bytes:Buffer.byteLength(raw),sha256:preview.sha256});
  const legacy=payloadDigest(['material',payloadDigest(descriptor)]);
  const result=await simulateCheck(practice.root,'flash',preview.approval,new AbortController().signal,async(_,init)=>{
    const body=String(init?.body);
    assert.equal(payloadDigest(JSON.parse(body)),preview.payload);
    assert.ok(!body.includes(normalized) && !body.includes('e\u0301') && !body.includes('é'));
    return stream(preview.model,'fixture{pass}');
  },practice);
  assert.ok(result.ok);
  using db=new PersonalDatabase(result.database,{readOnly:true});
  const family=db.prepare('SELECT family FROM batch_alias WHERE alias=?');
  assert.equal(family.get(legacy)?.family,legacy);
  assert.equal(family.get(normalized)?.family,legacy);
});

function responseStream(model: string, name: string, args: unknown) {
  const item = { type: 'function_call', name, id: 'fc_1', call_id: 'call_1', arguments: JSON.stringify(args) };
  const data = [
    { type: 'response.created', response: { id: 'resp_a', model, status: 'in_progress' } },
    { type: 'response.output_item.added', output_index: 0, item: { ...item, arguments: '' } },
    { type: 'response.output_item.done', output_index: 0, item },
    { type: 'response.completed', response: { id: 'resp_a', model, status: 'completed', output: [item],
      usage: { input_tokens: 82, output_tokens: 13, total_tokens: 95, input_tokens_details: { cached_tokens: 20 } } } },
  ];
  return new Response(data.map(chunk => 'event: ' + chunk.type + '\ndata: ' + JSON.stringify(chunk) + '\n\n').join(''),
    { headers: { 'Content-Type': 'text/event-stream' } });
}

type WireMessage = { type?: string; role?: string; output?: string; content?: string };
function wireMessages(body: string): WireMessage[] {
  const { messages, input } = JSON.parse(body);
  return messages ?? input;
}
function toolResult(body: string) {
  const message = wireMessages(body).findLast(m => m.type === 'function_call_output' || m.role === 'tool');
  if (!message) throw new Error('Missing tool reply');
  return JSON.parse(message.output ?? message.content!);
}

function reviewStream(model: string, responses: boolean, text: string) {
  if (!responses) {
    const data = [
      { model, id: 'review', choices: [{ index: 0, delta: { role: 'assistant', content: text }, finish_reason: null }] },
      { model, id: 'review', choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] },
      { model, id: 'review', choices: [], usage: { prompt_tokens: 56, completion_tokens: 12, total_tokens: 68 } },
    ];
    return new Response(data.map(x => 'data: ' + JSON.stringify(x) + '\n\n').join('') + 'data: [DONE]\n\n',
      { headers: { 'Content-Type': 'text/event-stream' } });
  }
  const message = { type: 'message', id: 'msg_review', role: 'assistant', content: [{ type: 'output_text', text, annotations: [] }] };
  const data = [
    { type: 'response.created', response: { id: 'resp_review', model, status: 'in_progress' } },
    { type: 'response.output_item.added', output_index: 0, item: { ...message, content: [] } },
    { type: 'response.output_text.delta', item_id: message.id, output_index: 0, content_index: 0, delta: text },
    { type: 'response.output_item.done', output_index: 0, item: message },
    { type: 'response.completed', response: { id: 'resp_review', model, status: 'completed', output: [message],
      usage: { input_tokens: 56, output_tokens: 12, total_tokens: 68 } } },
  ];
  return new Response(data.map(x => 'event: ' + x.type + '\ndata: ' + JSON.stringify(x) + '\n\n').join(''),
    { headers: { 'Content-Type': 'text/event-stream' } });
}

for (const route of ['flash', 'luna-responses', 'sol'] as const) {
  test('T07 T25 public exercise can explore, correct a rejected candidate, and settle / ' + route, async t => {
    const practice = exercise(t);
    const p = await previewCheck(route, practice);
    assert.equal(p.requests, null);
    assert.equal(p.maxTokens, null);
    assert.equal(p.reasoning, true);
    assert.ok(!JSON.stringify(p).includes('green'));
    const sent: string[] = [];
    const r = await simulateCheck(practice.root, route, p.approval, new AbortController().signal, async (_url, init) => {
      sent.push(String(init!.body));
      const name = sent.length === 1 ? 'run_command' : 'ctf_submit';
      const args = sent.length === 1 ? { command: 'wc', args: ['-l', 'input'] } :
        { candidate: sent.length === 2 ? 'incorrect' : 'fixture{pass}' };
      return route === 'flash' ? stream(p.model, '', undefined, true, name, args) : responseStream(p.model, name, args);
    }, practice);
    assert.equal(r.ok, true, JSON.stringify({ r, n: sent.length }));
    assert.equal(r.realPasses, 0);
    assert.equal(r.requests, 3);
    assert.equal(statSync(r.database).mode & 0o077, 0);
    assert.match(toolResult(sent[1]!).result, /^\s*2\s+input\s*$/);
    assert.ok(sent[2]!.includes('rejected'));
    for (const payload of sent) {
      assert.ok(!payload.includes('incorrect') && !payload.includes('fixture{pass}') &&
        !payload.includes('expected.sha256') && !payload.includes(key));
    }
    assert.deepEqual(r.usage, { input: 186, cacheRead: 60, cacheWrite: 0, output: 39 });
    await assert.rejects(simulateCheck(practice.root, route, p.approval, new AbortController().signal,
      async () => { throw new Error('never'); }, { ...practice, capMicros: p.capMicros + 1 }), /Approval/);
  });
}

for (const input of [null, '', ' \r\n\t\u3000'] as const) {
  const label = input === null ? 'prompt only' : input.length ? 'exact whitespace' : 'empty file';
  test('T03 T06 practice command receives the original input / ' + label, async t => {
    const practice = exercise(t, input);
    const p = await previewCheck('flash', practice);
    assert.ok('bytes' in p && 'sha256' in p);
    const bytes = Buffer.from(input ?? '');
    assert.equal(p.bytes, bytes.length);
    assert.equal(p.sha256, input === null ? null : createHash('sha256').update(bytes).digest('hex'));
    const sent: string[] = [];
    const r = await simulateCheck(practice.root, 'flash', p.approval, new AbortController().signal, async (_, init) => {
      sent.push(String(init!.body));
      return sent.length === 1 ? stream(p.model, '', undefined, true, 'run_command', {
        command: 'python3', code: 'print(list(open("input", "rb").read()))',
      }) : stream(p.model, 'fixture{pass}');
    }, practice);
    assert.ok(r.ok);
    assert.deepEqual([r.requests, r.pending, r.cleanup], [2, 0, 'released']);
    const first = wireMessages(sent[0]!).find(m => m.role === 'user')!;
    const fields = JSON.parse(first.content!) as { field: string; text: string }[];
    assert.deepEqual(fields.map(f => f.field), ['prompt']);
    assert.equal(fields[0]!.text.includes('letters.txt'), input !== null);
    const result = toolResult(sent[1]!);
    assert.equal(result.exit, 0);
    assert.deepEqual(JSON.parse(result.result), Array.from(bytes));
  });
}

for (const route of ['flash', 'sol', 'raccoon'] as const) {
  test('T03 T07 T23 T25 T34 T35 practice tools, independent review and clean-room accounting / ' + route, async t => {
    const raw = Buffer.concat([Buffer.from([0xff, 0]), Buffer.from('synthetic-file-only')]);
    const practice = { ...exercise(t, raw), ...(route==='raccoon' && {egress:{mode:'task' as const,minIntervalMs:40}}) };
    const p = await previewCheck(route, practice);
    const { model, config } = profile(route, practice);
    assert.equal(p.maxOutputTokens, 16_384);
    assert.equal(model.contextWindow, 128_000);
    assert.equal(p.requests, null);
    assert.ok(config.memoryAgent && config.intentView);
    assert.equal(config.cleanRoomRetries, 1);
    for (const name of ['run_command', 'ask_memory', 'read_trace', 'propose_note', 'request_clean_room', 'ctf_submit']) {
      assert.ok(p.tools.includes(name), name);
    }
    const main: string[] = [], reviews: string[] = [];
    const transportStarts:number[]=[];
    const goal = '在本分支核对样本长度';
    const claim = '样本有 ' + raw.length + ' 个字节';
    const code = 'data = open("input", "rb").read()\nprint(len(data), data[0])';
    const quote = raw.length + ' 255';
    let citation!: TraceCitation;
    let basis!: { id: string; rev: number };
    let fault: unknown;
    const next = (name: string, args: unknown) => route !== 'sol' ? stream(p.model, '', undefined, true, name, args)
      : responseStream(p.model, name, args);
    const r = await simulateCheck(practice.root, route, p.approval, new AbortController().signal, async (_, init) => {
      try {
        transportStarts.push(Date.now());
        const wire = String(init!.body);
        if (!JSON.parse(wire).tools?.length) {
          reviews.push(wire);
          const messages = wireMessages(wire);
          const users = messages.filter(m => m.role === 'user');
          assert.equal(users.length, 1);
          const pkg = JSON.parse(users[0]!.content!) as ReviewPackage;
          assert.equal(pkg.target.assertion, claim);
          assert.deepEqual(pkg.evidence.map(e => e.citation), [citation]);
          assert.equal(pkg.evidence[0]!.slice, quote);
          return reviewStream(p.model, route === 'sol', JSON.stringify({
            verdict: 'supported', basis: '合成输出首列为字节数', citations: [citation],
          }));
        }
        main.push(wire);
        switch (main.length) {
          case 1: return next('run_command', { command: 'python3', code });
          case 2: {
            const result = toolResult(wire);
            assert.equal(result.exit, 0);
            assert.equal(result.reason, null);
            assert.equal(result.result, quote + '\n');
            assert.ok(result.traceId && result.version === 1 && result.field === 'result');
            citation = { traceId: result.traceId, version: result.version, field: result.field,
              start: 0, end: Buffer.byteLength(quote), quote };
            return next('read_trace', citation);
          }
          case 3: {
            const read = toolResult(wire);
            assert.deepEqual([read.status, read.text], ['ok', quote]);
            return next('propose_note', { kind: 'observe', citation });
          }
          case 4: {
            const { id, rev, status } = toolResult(wire);
            assert.equal(status, 'observed');
            basis = { id, rev };
            return next('propose_note', { kind: 'intent', goal, basis: [basis] });
          }
          case 5: {
            const intent = toolResult(wire);
            assert.deepEqual([intent.status, intent.state], ['inferred', 'open']);
            return next('ask_memory', { id: basis.id });
          }
          case 6: {
            const found = toolResult(wire);
            assert.equal(found.entries[0].id, basis.id);
            assert.equal(found.intents[0].goal, goal);
            return next('propose_note', { kind: 'fact', topic: 'length', assertion: claim, citations: [citation], verify: true });
          }
          case 7: {
            const fact = toolResult(wire);
            assert.equal(fact.status, 'verified');
            return next('ask_memory', { id: fact.id });
          }
          case 8: {
            const [entry] = toolResult(wire).entries;
            assert.deepEqual([entry.status, entry.assertion, entry.citations], ['verified', claim, [citation]]);
            return next('request_clean_room', {});
          }
          case 9: return next('ctf_submit', { candidate: 'fixture{pass}' });
          default: throw new Error('Unexpected extra request');
        }
      } catch (error) {
        // The adapter normally masks transport exceptions as network faults.
        fault = error;
        throw error;
      }
    }, practice);
    if (fault) throw fault;
    assert.ok(r.ok, JSON.stringify({ r, main: main.length, review: reviews.length }));
    assert.equal(r.network, false);
    assert.deepEqual(r.observations.flatMap(o => o.reviewTrigger ?? []), ['assess']);
    assert.equal(r.realPasses, 0);
    assert.equal(r.cleanup, 'released');
    assert.deepEqual([main.length, reviews.length, r.requests, r.pending, r.heldMicros], [9, 1, 10, 0, 0]);
    const transcript=localEvents(dirname(r.localTrace.file),r.trialId);
    assert.ok(transcript.some(e=>e.type==='memory' && e.event==='intent_revised' && e.value.goal===goal));
    assert.ok(transcript.some(e=>e.type==='memory' && e.event==='entry_revised' && e.value.status==='verified'));
    assert.equal(transcript.filter(e=>e.type==='response' && e.reviewTrigger==='assess').length,1);
    const lastRequest=transcript.findLast(e=>e.type==='request');
    assert.ok(!JSON.stringify(lastRequest.body).includes(goal));
    assert.deepEqual(r.usage, { input: 9 * 62 + 56, cacheRead: 9 * 20, cacheWrite: 0, output: 9 * 13 + 12 });
    assert.ok(!reviews[0]!.includes(goal) && !reviews[0]!.includes('核对本地样本') && !reviews[0]!.includes('main.py'));
    assert.ok(main[8]!.includes('核对本地样本'));
    for (const value of [goal, claim, citation.traceId]) assert.ok(!main[8]!.includes(value));
    for (const wire of [...main, ...reviews]) {
      for (const value of ['synthetic-file-only', 'fixture{pass}', 'expected.sha256', key]) assert.ok(!wire.includes(value));
    }
    const db = new Evaluation(r.database, { readOnly: true });
    const book = new Ledger(r.database, Date.now, true);
    try {
      const report = db.report(r.trialId);
      assert.ok(!report.blind && report.jobId);
      const state = book.state(report.jobId);
      const attempts = book.attempts(report.jobId);
      assert.deepEqual([state.rounds, state.rooms, report.usage.memoryReviews], [9, 1, 1]);
      assert.deepEqual(attempts.map(a => a.purpose), [...Array(6).fill('main'), 'review', 'main', 'main', 'main']);
      assert.ok(attempts.every(a => a.stage === 'settled' && a.delivered));
      assert.ok(attempts.slice(0, 9).every(a => a.branch === attempts[0]!.branch));
      assert.notEqual(attempts[9]!.branch, attempts[0]!.branch);
      if (route==='raccoon') {
        assert.equal(p.currency,'TOK');
        assert.equal(transportStarts.length,attempts.length);
        for (const [i,start] of transportStarts.entries()) {
          assert.ok(attempts[i]!.transportAt!<=start && start<=attempts[i]!.dispatchBoundAt!);
          if (i) assert.ok(start-transportStarts[i-1]!>=40 &&
            attempts[i]!.transportAt!-attempts[i-1]!.dispatchBoundAt!>=40);
        }
      }
      let spent = 0;
      for (const attempt of attempts) {
        assert.ok(spent + attempt.upper.micros <= p.capMicros);
        const actual = charge(p.price, attempt.usage!);
        assert.deepEqual(attempt.actual, actual);
        spent += actual.micros;
      }
      assert.equal(r.tariffCeilingMicros, spent);
      assert.equal(report.usage.knownMicros, spent);
    } finally { book.close(); db.close(); }
  });
}

test('peak and relay tariffs preserve the full output when funded and apply the factor once', t => {
  const testCase = { ...exercise(t), capMicros: 100000 };
  const sol = profile('sol', testCase).preview;
  assert.equal(sol.firstOutput, 16384);
  assert.deepEqual(sol.multiplier, { numerator: 4, denominator: 70 });
  assert.equal(sol.price.output / sol.price.unit, 40 / 70);
  assert.equal(profile('luna-responses', testCase).preview.price.output, 200);
  assert.equal(profile('flash', testCase).preview.price.output, 800);
  const rate = { input: 2, output: 3, cacheRead: 1, cacheWrite: 4, unit: 1 };
  assert.equal(outputAllowance(rate, 10, 1000, 3040), 1000);
  assert.equal(outputAllowance(rate, 10, 1000, 3039), 999);
  assert.equal(outputAllowance(rate, 10, 1000, 43), 1);
  assert.equal(outputAllowance(rate, 10, 1000, 42), 0);
});

test('T07 reserve and wire output follow confirmed remaining balance without an extra request', async t => {
  const initial = exercise(t);
  const { preview } = profile('flash', initial);
  const practice = { ...initial, capMicros: upperBound(preview.price, preview.firstInputCeiling, 8192).micros };
  const p = await previewCheck('flash', practice);
  assert.ok(p.firstOutput < p.maxOutputTokens && p.firstOutput > 0);
  const outputs: number[] = [];
  const run = await simulateCheck(practice.root, 'flash', p.approval, new AbortController().signal, async (_, init) => {
    outputs.push(JSON.parse(String(init!.body)).max_tokens);
    return outputs.length === 1 ? stream(p.model, '', undefined, true, 'ask_memory', { name: 'letters.txt', limit: 1 }) :
      stream(p.model, 'fixture{pass}');
  }, practice);
  assert.ok(run.ok);
  assert.equal(outputs[0], p.firstOutput);
  assert.ok(outputs[1]! < outputs[0]!);
  assert.equal(run.tariffCeilingMicros, 458);
});

test('token rejection is scoped to one action and never poisons the credential', async t => {
  const practice = exercise(t);
  assert.equal(classify(503, 'token 无效'), 'token_rejected');
  assert.equal(classify(200, 'invalid_api_key'), 'token_rejected');
  const p = await previewCheck('luna-responses', practice);
  const first = await simulateCheck(practice.root, 'luna-responses', p.approval, new AbortController().signal,
    async () => Response.json({ message: 'invalid token' }, { status: 503 }), practice);
  assert.equal(first.pending, 1);
  assert.equal(first.observation.fault, 'token_rejected');
  const other = { ...practice, capMicros: 100000 };
  const next = await previewCheck('sol', other);
  const second = await simulateCheck(practice.root, 'sol', next.approval, new AbortController().signal,
    async () => responseStream(next.model, 'ctf_submit', { candidate: 'fixture{pass}' }), other);
  assert.ok(second.ok);
  assert.equal(second.listPriceMicros, 256);
  assert.equal(second.tariffCeilingMicros, 15);
  const view = new Evaluation(second.database, { readOnly: true });
  try {
    const old = view.report(first.trialId);
    assert.ok(!old.blind && old.usage.pending === 1 && old.usage.heldMicros === p.reserve.micros);
    assert.equal(old.usage.tariffCeilingMicros, null);
  } finally { view.close(); }
});

test('T07 T44 contradictory usage aliases cannot settle', () => {
  const u = { prompt_tokens: 10, completion_tokens: 1, total_tokens: 11, prompt_cache_hit_tokens: 1 };
  for (const conflict of [{ input_tokens: 30 }, { output_tokens: 2 },
    { prompt_tokens_details: { cached_tokens: 1 }, input_tokens_details: { cached_tokens: 2 } }]) {
    assert.throws(() => counters({ ...u, ...conflict }));
  }
});

test('T08 receipt cuts off the rest of the same response before another effect', async t => {
  const practice = exercise(t);
  const p = await previewCheck('flash', practice);
  const run = await simulateCheck(practice.root, 'flash', p.approval, new AbortController().signal, async () => {
    const raw = await stream(p.model, 'fixture{pass}').text();
    const lines = raw.split('\n');
    const event = JSON.parse(lines[0]!.slice(6));
    event.choices[0].delta.tool_calls.push({ index: 1, id: 'tool-b', type: 'function',
      function: { name: 'run_command', arguments: JSON.stringify({ command: 'wc', args: ['input'] }) } });
    lines[0] = 'data: ' + JSON.stringify(event);
    return new Response(lines.join('\n'), { headers: { 'Content-Type': 'text/event-stream' } });
  }, practice);
  assert.ok(run.ok);
  assert.deepEqual(run.tools?.map(t => t.tool), ['ctf_submit']);
  assert.equal(run.commands?.length, 0);
});

test('T25 authorized history matches the credential-redacted evidence, including command output', async t => {
  const practice = exercise(t, 'token=FAKE-123\n');
  const p = await previewCheck('flash', practice);
  const seen: string[] = [];
  const run = await simulateCheck(practice.root, 'flash', p.approval, new AbortController().signal, async (_, init) => {
    seen.push(String(init?.body));
    if (seen.length === 1) return stream(p.model, '', undefined, true, 'ctf_material', { name: 'letters.txt' });
    if (seen.length === 2) return stream(p.model, '', undefined, true, 'run_command', { command: 'head', args: ['input'] });
    return stream(p.model, 'fixture{pass}');
  }, practice);
  assert.ok(run.ok);
  assert.equal(seen.length, 3);
  assert.ok(!seen.join('').includes('FAKE-123'));
  for (const wire of seen.slice(1)) assert.match(toolResult(wire).result, /REDACTED/);
  const events=localEvents(dirname(run.localTrace.file),run.trialId);
  assert.equal(events.find(e=>e.type==='execution' && e.tool==='run_command').output,'token=FAKE-123\n');
  assert.ok(events.filter(e=>e.type==='tool_result').every(e=>!e.result.includes('FAKE-123')));
});

test('T31 real provider entry requires a freeze before reading practice materials', async t => {
  const practice = exercise(t);
  await assert.rejects(runCheck(practice.root, 'flash', '', '', new AbortController().signal,
    { ...practice, directory: 'absent' }), /Freeze policy/);
  await assert.rejects(simulateCheck(practice.root, 'flash', '', new AbortController().signal, globalThis.fetch, practice),
    /mock is required/);
});

test('T31 T34 selection binds a pre-material policy, including review configuration and amount', async t => {
  const { freezePolicy } = await import('../src/provider/freeze.js');
  const { policySpec } = await import('../src/provider/plan.js');
  const original = exercise(t);
  const spec = await policySpec('flash', original.capMicros);
  const practice = { ...original, policyId: freezePolicy(original.root, spec).id };
  const p = await previewCheck('flash', practice, original.root);
  await assert.rejects(previewCheck('flash', { ...practice, capMicros: practice.capMicros + 1 }, original.root));
  const result = await simulateCheck(original.root, 'flash', p.approval, new AbortController().signal,
    async () => stream(p.model, 'fixture{pass}'), practice);
  assert.ok(result.ok && result.memory?.enabled && result.memory.intentView);
  assert.equal(result.memory.reviews, 0);
});

const sseHeaders = { 'Content-Type': 'text/event-stream' };
function dataEvent(value: unknown) { return 'data: ' + JSON.stringify(value) + '\n\n'; }

for (const count of [1, 4096]) {
  test('T07 T44 legal small SSE events through Pi / ' + count, async t => {
    const p = await previewCheck('flash');
    const delta = dataEvent({ model: p.model, id: 'unit', object: 'chat.completion.chunk',
      created: 1, system_fingerprint: 'x'.repeat(128), choices: [{ index: 0, delta: { content: 'a' }, finish_reason: null }] });
    const prefix = delta.repeat(count);
    assert.equal(Buffer.byteLength(prefix) > 1_048_576, count > 1);
    const result = await simulateCheck(root(t), 'flash', p.approval, new AbortController().signal,
      async () => new Response(prefix + await stream(p.model, 'EBDAC').text(), { headers: sseHeaders }));
    assert.equal(result.observation.fault, undefined);
    assert.equal(result.ok, true);
    assert.equal(result.requests, 1);
    assert.equal(result.heldMicros, 0);
    assert.equal(result.tariffCeilingMicros, 229);
  });
}

// The local Chat Completions endpoint sends an empty choice with its final counters.
for (const variant of ['empty','duplicate','text','late_tool','terminal','index','extra','missing','conflict','other_id','other_route','after_done'] as const) {
  test('P1 T07 T44 local Flash usage trailer / '+variant,async t=>{
    const route=variant==='other_route'?'flash':'raccoon';
    const p=await previewCheck(route);
    const [start,end,bill]=(await stream(p.model,'EBDAC').text()).split('\n\n').slice(0,3).map(s=>JSON.parse(s.slice(6)));
    const delta=variant==='text'?{content:'late'}:variant==='late_tool'?start.choices[0].delta:{};
    const choice={index:variant==='index'?1:0,delta,finish_reason:variant==='terminal'?'tool_calls':null,
      ...(variant==='extra' && {message:{content:'late'}})};
    const trailer={...bill,choices:[choice],id:variant==='other_id'?'other':bill.id,
      ...(variant==='missing' && {usage:null})};
    const done='data: [DONE]\n\n';
    const extra=variant==='duplicate'?dataEvent(trailer):variant==='conflict'
      ?dataEvent({...trailer,usage:{prompt_tokens:82,completion_tokens:14,total_tokens:96}}):'';
    const tail=variant==='after_done'?done+dataEvent(trailer):dataEvent(trailer)+extra+done;
    let hits=0;
    const run=await simulateCheck(root(t),route,p.approval,AbortSignal.timeout(20000),async()=>{
      hits++;
      return new Response(dataEvent(start)+dataEvent(end)+tail,{headers:sseHeaders});
    });
    const accepted=variant==='empty'||variant==='duplicate';
    const settled=!['missing','conflict','other_id','after_done'].includes(variant);
    assert.equal(hits,1);
    assert.equal(run.candidateAccepted,accepted,run.observation.protocol?.code);
    assert.equal(run.observation.fault,accepted?undefined:variant==='conflict'?'usage_conflict':'protocol');
    assert.equal(run.pending,settled?0:1);
    assert.equal(run.tariffCeilingMicros,settled?(route==='flash'?229:95):null);
    const db=new Evaluation(run.database,{readOnly:true});
    try {
      const report=db.report(run.trialId);
      assert.ok(!report.blind && report.receipts.length===(accepted?1:0));
    } finally {db.close();}
  });
}

for (const route of ['raccoon','flash'] as const) {
  for (const [variant,choices] of [['false',[false]],['zero',[0]],['empty string',['']],['null',[null]]] as const) {
    test('P1 T07 T44 malformed Chat usage trailer / '+route+' / '+variant,async t=>{
      const p=await previewCheck(route);
      const [start,end,bill]=(await stream(p.model,'EBDAC').text()).split('\n\n').slice(0,3).map(s=>JSON.parse(s.slice(6)));
      const wire=dataEvent(start)+dataEvent(end)+dataEvent({...bill,choices})+'data: [DONE]\n\n';
      const run=await simulateCheck(root(t),route,p.approval,AbortSignal.timeout(20000),
        async()=>new Response(wire,{headers:sseHeaders}));
      assert.equal(run.candidateAccepted,false);
      assert.equal(run.observation.protocol?.code,'chat_choices');
      assert.equal(run.observation.protocol.usage,'confirmed');
      assert.equal(run.tariffCeilingMicros,route==='flash'?229:95);
      assert.equal(run.pending,0);
    });
  }
}

for (const variant of ['missing','multiple'] as const) {
  test('P1 T07 T44 malformed Chat usage trailer / conflicting '+variant,async t=>{
    const p=await previewCheck('raccoon');
    const [start,end,bill]=(await stream(p.model,'EBDAC').text()).split('\n\n').slice(0,3).map(s=>JSON.parse(s.slice(6)));
    const choice={index:0,delta:{},finish_reason:null};
    const conflict={...bill,choices:variant==='missing'?undefined:[choice,choice],
      usage:{...bill.usage,completion_tokens:14,total_tokens:96}};
    const wire=dataEvent(start)+dataEvent(end)+dataEvent({...bill,choices:[choice]})+dataEvent(conflict)+'data: [DONE]\n\n';
    const run=await simulateCheck(root(t),'raccoon',p.approval,AbortSignal.timeout(20000),
      async()=>new Response(wire,{headers:sseHeaders}));
    assert.equal(run.candidateAccepted,false);
    assert.equal(run.observation.protocol?.code,'chat_choices');
    assert.equal(run.observation.protocol.usage,'conflict');
    assert.equal(run.tariffCeilingMicros,null);
    assert.equal(run.pending,1);
    assert.equal(run.heldMicros,p.reserve.micros);
  });
}

for (const [mode, fault, settled] of [
  ['broken', 'network', false], ['broken_after_usage', 'network', true],
  ['cancel', 'aborted', false], ['cancel_after_usage', 'aborted', true],
  ['oversize', 'response_limit', false], ['oversize_after_usage', 'response_limit', true],
  ['malformed', 'protocol', true], ['bad_utf8', 'protocol', false],
  ['provider', 'provider_error', true], ['partial_args', 'protocol', true],
  ['different_id', 'protocol', false], ['conflict', 'usage_conflict', false],
  ['early_usage', 'usage_missing', false], ['late_tool', 'protocol', true],
  ['zero_bill', 'usage_conflict', false], ['spliced', 'protocol', true], ['empty_args', 'protocol', true], ['suffix_bill', 'protocol', false],
  ['trailing', 'protocol', false], ['double_finish', 'protocol', true],
  ['duplicate', undefined, true], ['split', undefined, true],
] as const) {
  test('T07 T44 SSE delivery and single settlement / ' + mode, { timeout: 10000 }, async t => {
    const p = await previewCheck('flash');
    const controller = new AbortController();
    const raw = await stream(p.model, 'EBDAC').text();
    const [start, end, bill] = raw.split('\n\n').slice(0, 3).map(s => JSON.parse(s.slice(6)));
    const done = 'data: [DONE]\n\n';
    const beforeDone = raw.slice(0, -done.length);
    const changed = { ...bill, usage: { ...bill.usage, completion_tokens: 14, total_tokens: 96 } };
    let hits = 0, cancelled = false;
    const run = await simulateCheck(root(t), 'flash', p.approval, controller.signal, async () => {
      hits++;
      const response = (body: string | ReadableStream<Uint8Array> | Buffer<ArrayBuffer>) =>
        new Response(body, { headers: sseHeaders });
      if (mode === 'split') {
        const prefix = ': 保活\n\n' + dataEvent({ model: p.model, id: 'unit', choices: [
          { index: 0, delta: { content: '🧩' } }] }).replace(',"id"', ',\ndata: "id"');
        const bytes = Buffer.from((prefix + raw).replaceAll('\n', '\r\n'));
        return response(new ReadableStream({ start(c) {
          for (const b of bytes) c.enqueue(Uint8Array.of(b));
          c.close();
        } }));
      }
      if (mode === 'zero_bill') return stream(p.model, 'EBDAC', { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 });
      if (mode === 'bad_utf8') return response(Buffer.from([100,97,116,97,58,255,10,10]));
      if (mode === 'malformed') return response(beforeDone + 'data: {bad}\n\n' + done);
      if (mode === 'partial_args') return response(raw.replace('EBDAC\\"}', 'EBDAC'));
      if (mode === 'provider') return response('event: error\n' + dataEvent({ ...bill, error: { message: key } }));
      if (mode === 'duplicate') return response(beforeDone + dataEvent(bill) + done);
      if (mode === 'conflict') return response(beforeDone + dataEvent(changed) + done);
      if (mode === 'different_id') return response(dataEvent(start) + dataEvent(end) + dataEvent({ ...bill, id: 'other' }) + done);
      if (mode === 'early_usage') return response(dataEvent({ ...start, usage: bill.usage }) + dataEvent(end) + done);
      if (mode === 'late_tool') return response(dataEvent(end) + dataEvent(start) + dataEvent(bill) + done);
      if (mode === 'double_finish') return response(beforeDone + dataEvent(end) + done);
      if (mode === 'suffix_bill') return response(dataEvent(start) + dataEvent(end) + done + dataEvent(bill));
      if (mode === 'spliced' || mode === 'empty_args') {
        const fn = start.choices[0].delta.tool_calls[0].function;
        const suffix = fn.arguments.slice(4);
        fn.arguments = mode === 'empty_args' ? '' : fn.arguments.slice(0, 4);
        const second = structuredClone(start);
        second.choices[0].delta.tool_calls[0] = { index: 0, id: 'other', function: { name: 'other', arguments: suffix } };
        return response(dataEvent(start) + (mode === 'spliced' ? dataEvent(second) : '') + dataEvent(end) + dataEvent(bill) + done);
      }
      if (mode === 'trailing') return response(raw + dataEvent(changed) + done);
      const initial = settled ? beforeDone : dataEvent(start);
      if (mode.startsWith('oversize')) return response(initial + 'x'.repeat(p.responseLimits.eventBytes + 1));
      let sent = false;
      return response(new ReadableStream({
        pull(c) {
          if (!sent) { sent = true; c.enqueue(Buffer.from(initial)); return; }
          if (mode.startsWith('broken')) c.error(new Error(key));
          else controller.abort();
        },
        cancel() { cancelled = true; },
      }, { highWaterMark: 0 }));
    });
    assert.equal(run.observation.fault, fault);
    assert.equal(!!run.observation.protocol,fault==='protocol');
    if (mode==='bad_utf8') assert.equal(run.observation.protocol?.code,'invalid_utf8');
    if (mode==='spliced') assert.equal(run.observation.protocol?.code,'chat_tool_delta');
    if (mode==='different_id') assert.equal(run.observation.protocol?.usage,'conflict');
    assert.equal(run.candidateAccepted, !fault);
    assert.equal(run.pending, settled ? 0 : 1);
    assert.equal(run.tariffCeilingMicros, settled ? 229 : null);
    assert.equal(run.heldMicros, settled ? 0 : p.reserve.micros);
    assert.equal(run.requests, 1);
    assert.equal(hits, 1);
    if (mode.startsWith('cancel')) assert.ok(cancelled);
    assert.ok(!JSON.stringify(run).includes(key));
    const db = new Evaluation(run.database, { readOnly: true });
    try {
      const r = db.report(run.trialId);
      assert.ok(!r.blind && r.receipts.length === (fault ? 0 : 1));
    } finally { db.close(); }
  });
}

for (const mode of ['failed','embedded','error','sse_error','conflict','control'] as const) {
  test('T07 T44 a failed Responses stream cannot recover from a second terminal / '+mode,async t=>{
    const p=await previewCheck('luna-responses');
    let hits=0;
    const marker='private-error-details';
    const r=await simulateCheck(root(t),'luna-responses',p.approval,new AbortController().signal,async()=>{
      hits++;
      const raw=await responseStream(p.model,'ctf_submit',{candidate:'RPQ'}).text();
      const rows=raw.trim().split('\n\n');
      const error={code:'rate_limit_exceeded',message:marker};
      const response={id:'resp_a',model:p.model,status:'failed',error,
        ...(mode==='conflict' && {usage:{input_tokens:1,output_tokens:1,total_tokens:9}})};
      const event=mode==='error'?{type:'error',...error}:mode==='embedded'?{type:'response.in_progress',response}:
        mode==='sse_error'?{type:'response.in_progress',code:error.code}:{type:'response.failed',response};
      if(mode!=='control')rows.splice(-1,0,(mode==='sse_error'?'event: response.failed\n':'')+dataEvent(event).trimEnd());
      return new Response(rows.join('\n\n')+'\n\n',{headers:sseHeaders});
    });
    assert.equal(hits,1);
    assert.equal(r.candidateAccepted,mode==='control');
    assert.equal(r.pending,mode==='control'?0:1);
    assert.ok(!JSON.stringify(r).includes(marker));
    const view=receptionSummary(r.observation);
    if(mode==='control'){assert.equal(view.streamError,undefined);return;}
    assert.equal(view.fault,'provider_error');
    assert.deepEqual(view.streamError,{source:mode==='failed'||mode==='conflict'?'response.failed':mode,
      reason:'rate_limit_exceeded',event:4,doneCalls:1,partialTool:false,usage:mode==='conflict'?'conflict':'missing'});
    assert.ok(!r.observation.complete);
    assert.ok(!readFileSync(r.localTrace.file,'utf8').includes(marker));
  });
}

for (const mode of ['output', 'arguments', 'unfinished', 'usage', 'id', 'status'] as const) {
  test('T07 T44 Responses terminal consistency / ' + mode, async t => {
    const p = await previewCheck('luna-responses');
    const result = await simulateCheck(root(t), 'luna-responses', p.approval, new AbortController().signal, async () => {
      const raw = await responseStream(p.model, 'ctf_submit', { candidate: 'RPQ' }).text();
      const events = raw.trim().split('\n\n').map(s => JSON.parse(s.split('data: ')[1]!));
      const terminal = events.at(-1).response;
      if (mode === 'status') events[2].item.status = terminal.output[0].status = 'incomplete';
      if (mode === 'output') terminal.output = [];
      if (mode === 'arguments') terminal.output[0].arguments = '{}';
      if (mode === 'unfinished') events.splice(2, 1);
      if (mode === 'id') terminal.id = 'other';
      if (mode === 'usage') {
        events[0].response.usage = terminal.usage;
        delete terminal.usage;
      }
      return new Response(events.map(dataEvent).join(''), { headers: sseHeaders });
    });
    assert.equal(result.observation.fault, mode === 'usage' ? 'usage_missing' : 'protocol');
    const codes={output:'done_count',arguments:'done_arguments',unfinished:'missing_done',
      usage:undefined,id:'response_id',status:'item_status'};
    assert.equal(result.observation.protocol?.code,codes[mode]);
    assert.equal(result.candidateAccepted, false);
    assert.equal(result.pending, ['id', 'usage'].includes(mode) ? 1 : 0);
  });
}

for (const escaped of [false, true]) {
  test('T06 T07 T46 maximum command output, same size / escaped=' + escaped, async t => {
    const practice = exercise(t);
    const p = await previewCheck('flash', practice);
    const sent: string[] = [];
    const run = await simulateCheck(practice.root, 'flash', p.approval, new AbortController().signal, async (_, init) => {
      sent.push(String(init!.body));
      return sent.length === 1 ? stream(p.model, '', undefined, true, 'run_command', {
        command: 'python3', code: 'print(chr(' + (escaped ? 0 : 65) + ') * 65536, end="")',
      }) : stream(p.model, 'fixture{pass}');
    }, practice);
    assert.equal(run.commands?.length, 1);
    assert.equal(sent.length, 2, run.reason);
    assert.ok(run.ok);
    assert.equal(JSON.parse(sent[1]!).max_tokens, 16384);
    assert.ok(Buffer.byteLength(sent[1]!) + p.maxOutputTokens <= 128000);
    const reply = toolResult(sent[1]!);
    if (!escaped) {
      assert.equal(reply.result, 'A'.repeat(65536));
      assert.equal(run.observation.outputPages, undefined);
    } else {
      assert.equal(reply.bytes, 65536);
      assert.ok(reply.partial && !('result' in reply));
      assert.deepEqual(run.observation.outputPages, [{ index: 0, bytes: 65536, ...reply.omitted }]);
      t.diagnostic(JSON.stringify({ bytes: Buffer.byteLength(sent[1]!), omitted: reply.omitted }));
    }
  });
}

for (const route of ['flash', 'sol'] as const) for (const structuredOutput of [false, true]) {
  test('T07 T35 T45 T46 Pi resolves a goal with repeated large results / ' + route + '/' + structuredOutput, async t => {
    const marker = 'middle-record';
    const practice = { ...exercise(t, marker), capMicros: 2_000_000, structuredOutput };
    const p = await previewCheck(route, practice);
    const ask = (name: string, args: object) => route === 'flash' ?
      stream(p.model, '', undefined, true, name, args) : responseStream(p.model, name, args);
    const command = (code: string) => ask('run_command', { command: 'python3', code });
    const goal = '核对公告正文';
    const ref = ({ id, rev }: { id: string; rev: number }) => ({ id, rev });
    let basis: ReturnType<typeof ref>, intent: ReturnType<typeof ref>, found: ReturnType<typeof ref>;
    let pointer: Pick<TraceCitation, 'traceId' | 'version' | 'field'>;
    const target = (state: string, args = {}) => ask('propose_note', { kind: 'intent', state, goal, basis: [basis], ...args });
    const sent: number[] = [];
    let fault: unknown;
    const run = await simulateCheck(practice.root, route, p.approval, new AbortController().signal, async (_, init) => {
      try {
        const wire = String(init!.body);
        const messages = wireMessages(wire);
        const body = JSON.parse(wire);
        assert.equal(body.max_tokens ?? body.max_output_tokens, 16384);
        sent.push(Buffer.byteLength(wire));
        assert.ok(sent.at(-1)! + 16384 <= 128000);
        const latest = () => {
          const entry = messages.findLast(m => m.role === 'tool' || m.type === 'function_call_output');
          assert.ok(entry, 'missing latest tool result at round ' + sent.length);
          return JSON.parse((entry.content ?? entry.output)!);
        };
        const retainedHistory = () => {
          assert.equal(messages.filter(m => m.role === 'tool' || m.type === 'function_call_output').length, sent.length-1);
          assert.ok(wire.includes(goal) && wire.includes('testing') && wire.includes('header'));
          assert.ok(wire.includes('no supplementary sheet'));
        };
        switch (sent.length) {
          case 1: return command('print("header")');
          case 2: {
            const { traceId, version, field } = latest();
            return ask('propose_note', { kind: 'observe', citation: { traceId, version, field, start: 0, end: 6, quote: 'header' } });
          }
          case 3: basis = ref(latest()); return target('open');
          case 4: return target('testing', ref(latest()));
          case 5: {
            assert.equal(latest().state, 'testing');
            intent = ref(latest());
            return command('print("no supplementary sheet"); raise SystemExit(7)');
          }
          case 6: {
            assert.equal(latest().exit, 7);
            return command('print("offset=32000\\n".ljust(32000,chr(0))+open("input").read()+chr(0)*32000+"TAIL",end="")');
          }
          case 7: {
            const { traceId, version, field, head, tail, parts, omitted, partial, bytes, exit, reason } = latest();
            if (structuredOutput) {
              assert.ok(partial && latest().lossless && wire.includes(goal));
              assert.equal(parts[2].start, 32000);
              assert.equal(parts[2].text, marker);
              assert.equal(parts.at(-1).text, 'TAIL');
            } else {
              retainedHistory();
              assert.ok(partial && head.text.startsWith('offset=32000') && tail.text.endsWith('TAIL'));
              assert.deepEqual([head.start, head.end, tail.start, tail.end], [0, omitted.start, omitted.end, bytes]);
              assert.ok(omitted.start < 32000 && omitted.end > 32000 + marker.length && !wire.includes(marker));
            }
            assert.deepEqual([exit, reason], [0, null]);
            pointer = { traceId, version, field };
            return ask('read_trace', { ...pointer, start: 32000, end: 32000 + marker.length });
          }
          case 8: {
            const { text, start, end } = latest();
            assert.equal(text, marker);
            return ask('propose_note', { kind: 'observe', citation: { ...pointer, start, end, quote: text } });
          }
          case 9: {
            found = ref(latest());
            assert.equal(latest().status, 'observed');
            return command('print(chr(1)*64000)');
          }
          case 10: {
            if (structuredOutput) assert.ok(latest().lossless && wire.includes(marker) && wire.includes(goal));
            else retainedHistory();
            assert.ok(latest().partial);
            return ask('ask_memory', { id: pointer.traceId, query: marker, limit: 1 });
          }
          case 11: {
            const slice = latest().slices[0];
            assert.ok(slice.quote.includes(marker) && slice.traceId === pointer.traceId);
            return ask('read_trace', slice);
          }
          case 12: {
            assert.ok(latest().text.includes(marker));
            return ask('ask_memory', { id: intent.id, limit: 1 });
          }
          case 13: {
            const item = latest().intents[0];
            assert.deepEqual(ref(item), intent);
            assert.equal(item.state, 'testing');
            return target('confirmed', { ...ref(item), results: [found] });
          }
          case 14: {
            assert.equal(latest().state, 'confirmed');
            return ask('ctf_submit', { candidate: 'fixture{pass}' });
          }
          default: throw new Error('Unexpected extra call');
        }
      } catch (e) { fault = e; throw e; }
    }, practice);
    if (fault) throw fault;
    assert.equal(run.requests, 14, run.reason);
    assert.ok(run.ok && run.cleanup === 'released');
    assert.equal(run.memory?.reviews, 0);
    t.diagnostic(JSON.stringify({ route, structuredOutput, bytes: sent.reduce((a, b) => a + b), peak: Math.max(...sent),
      first: sent[6], second: sent[9] }));
    assert.deepEqual(run.observations.flatMap((o, i) => o.outputPages ? [i + 1] : []),
      [7, 8, 9, 10, 11, 12, 13, 14]);
    assert.equal(run.pending, 0);
    assert.equal(run.rooms, 0);
    const db = new Evaluation(run.database, { readOnly: true });
    const ledger = new Ledger(run.database, Date.now, true);
    try {
      const report = db.report(run.trialId);
      assert.ok(!report.blind && report.jobId);
      const attempts = ledger.attempts(report.jobId);
      assert.deepEqual(attempts.map(r => r.input), sent);
      assert.ok(attempts.every(r => r.stage === 'settled' && r.delivered && r.output === 16384 && r.purpose === 'main'));
    } finally { ledger.close(); db.close(); }
  });
}

for (const mode of ['fits','shrink','disabled','impossible'] as const)
test('T07 T42 T45 reserve an abridged brief alongside a pageable tool result / '+mode, async t => {
  // A synthetic binary yields a pageable metadata reply without running a
  // command. Escaped fields make even that small result exceed the spare room.
  const source=Buffer.from([0xff]), asset='item-"'.repeat(39)+'.bin';
  const base=profile('raccoon',exercise(t,source,'fixture{pass}','base',asset));
  const capacity=base.model.contextWindow-base.preview.maxOutputTokens;
  // Each backslash in the prompt takes four bytes after both JSON encodings.
  const room=mode==='fits'?14000:mode==='impossible'?250:1400;
  const prompt='base'+'\\'.repeat(Math.floor((capacity-base.preview.firstInputCeiling-room)/4));
  const practice={...exercise(t,source,'fixture{pass}',prompt,asset),allowCompaction:mode!=='disabled'};
  const p=await previewCheck('raccoon',practice);
  assert.ok(capacity-p.firstInputCeiling>=room && capacity-p.firstInputCeiling<room+4);
  const sent:string[]=[];
  const run=await simulateCheck(practice.root,'raccoon',p.approval,t.signal,async(_,init)=>{
    sent.push(String(init!.body));
    return sent.length===1 ? stream(p.model,'',undefined,true,'ctf_material',{name:asset}) :
      stream(p.model,'fixture{pass}');
  },practice);
  assert.ok(run.observations.every(o=>o.purpose==='main'));
  if(mode==='impossible'){
    assert.equal(run.reason,'window_exhausted');
    assert.equal(sent.length,1);
    return;
  }
  assert.ok(run.ok,run.reason);
  assert.equal(sent.length,2);
  const wire=sent[1]!, messages=wireMessages(wire);
  assert.equal(run.memory?.briefs,1);
  assert.ok(Buffer.byteLength(wire)<=capacity);
  assert.equal(JSON.parse(wire).max_tokens,p.maxOutputTokens);
  assert.deepEqual(messages.map(m=>m.role),['system','user','assistant','tool','user']);
  const tool=toolResult(wire);
  assert.equal(tool.field,'result');
  if(mode==='fits'){
    assert.equal(JSON.parse(tool.result).name,asset);
    assert.ok(messages.at(-1)!.content!.includes(asset));
  } else {
    assert.equal(tool.partial,true);
    assert.equal(tool.read,'read_trace');
    assert.ok(tool.head.text && tool.tail.text);
    assert.match(messages.at(-1)!.content!,/另有 1 条记录因预算省略/);
  }
});

test('T40 T46 unrestricted lookup of escaped history remains usable after command paging', async t => {
  const practice = exercise(t);
  const p = await previewCheck('flash', practice);
  const sent: string[] = [];
  const run = await simulateCheck(practice.root, 'flash', p.approval, new AbortController().signal, async (_, init) => {
    sent.push(String(init!.body));
    if (sent.length === 1) return stream(p.model, '', undefined, true, 'run_command',
      { command: 'python3', code: 'print(chr(92)*65536, end="")' });
    if (sent.length === 2) return stream(p.model, '', undefined, true, 'ask_memory', { id: toolResult(sent[1]!).traceId });
    return stream(p.model, 'fixture{pass}');
  }, practice);
  assert.equal(sent.length, 3, run.reason);
  assert.ok(run.ok);
  const answer = toolResult(sent[2]!);
  assert.ok(answer.omitted > 0 && answer.slices.length > 0);
  assert.ok(answer.slices.every((s: TraceCitation) => s.field !== 'result' || s.quote === '\\'.repeat(s.end - s.start)));
  assert.ok(Buffer.byteLength(sent[2]!) + p.maxOutputTokens <= 128000);
});

test('T40 T45 T46 two large lookups leave space for every earlier tool pair', async t => {
  const practice = exercise(t);
  const p = await previewCheck('flash', practice);
  const sent: string[] = [];
  const run = await simulateCheck(practice.root, 'flash', p.approval, new AbortController().signal, async (_, init) => {
    sent.push(String(init!.body));
    if (sent.length < 4) return stream(p.model, '', undefined, true, 'run_command',
      { command: 'python3', code: 'print("prefix-' + sent.length + '" * 24)' });
    if (sent.length === 4) return stream(p.model, '', undefined, true, 'run_command',
      { command: 'python3', code: 'print(chr(92)*65536, end="")' });
    if (sent.length === 5) {
      const raw = await stream(p.model, '', undefined, true, 'ask_memory', { id: toolResult(sent[4]!).traceId }).text();
      const [line, ...rest] = raw.split('\n');
      const event = JSON.parse(line!.slice(6));
      const tools = event.choices[0].delta.tool_calls;
      tools.push({ ...tools[0], index: 1, id: 'tool-b' });
      return new Response(dataEvent(event) + rest.slice(1).join('\n'), { headers: sseHeaders });
    }
    return stream(p.model, 'fixture{pass}');
  }, practice);
  assert.equal(sent.length, 6, run.reason);
  assert.ok(run.ok);
  const messages = wireMessages(sent[5]!);
  const all = messages.filter(m => m.role === 'tool').map(m => JSON.parse(m.content!));
  assert.equal(all.length,6);
  const lookups=all.slice(-2);
  assert.ok(lookups.every(r => r.omitted && r.slices.length));
  assert.ok(all[0].result.includes('prefix-1'));
  assert.ok(Buffer.byteLength(sent[5]!) + p.maxOutputTokens <= 128000);
});

test('T31 experimental display binds policy, preview and approval without changing tools or the first request', async t => {
  const { freezePolicy } = await import('../src/provider/freeze.js');
  const { policySpec } = await import('../src/provider/plan.js');
  const base = exercise(t);
  const enabled = { ...base, structuredOutput: true };
  const preview = await previewCheck('flash', base);
  assert.deepEqual(preview, await previewCheck('flash', { ...base, structuredOutput: false }));
  const spec = await policySpec('flash', base.capMicros, false, true);
  const policyId = freezePolicy(base.root, spec).id;
  assert.equal(spec.outputView?.mode, 'structure-on-overflow');
  assert.deepEqual(profile('flash', base).body, profile('flash', enabled).body);
  assert.notEqual((await previewCheck('flash', enabled)).approval, preview.approval);
  await assert.rejects(previewCheck('flash', { ...base, policyId }, base.root));
  await assert.rejects(simulateCheck(base.root, 'flash', preview.approval, new AbortController().signal,
    async () => { throw new Error('Unexpected dispatch'); }, enabled), /Approval mismatch/);
  const practice = { ...enabled, policyId };
  const p = await previewCheck('flash', practice, base.root);
  const result = await simulateCheck(base.root, 'flash', p.approval, new AbortController().signal,
    async () => stream(p.model, 'fixture{pass}'), practice);
  assert.ok(result.ok);
});

const displayCases = [
  ...[false, true].map(structuredOutput => ({ block: false, structuredOutput, missedOnly: false })),
  ...[false, true].flatMap(missedOnly => ([false, ...variants] as const).map(structuredOutput =>
    ({ block: true, structuredOutput, missedOnly }))),
];
for (const { block, structuredOutput, missedOnly } of displayCases) {
  test('T07 T45 T46 two tools, three large turns / ' + (missedOnly ? 'misses/' : 'all/') + (block ? 'block/' : 'line/') + structuredOutput, async t => {
    const marker = '内页记录';
    const practice = { ...exercise(t, marker), capMicros: 2_000_000, structuredOutput };
    const p = await previewCheck('flash', practice);
    const sent: number[] = [];
    const visible: number[] = [], history: number[] = [];
    let fault: unknown;
    let reads = 0;
    const ask = (name: string, args: object) => stream(p.model, '', undefined, true, name, args);
    async function pair() {
      const command = (code: string) => ({ command: 'python3', code });
      const first = block ? command('s=("alpha"+chr(0)*4+chr(10)+"delta!"+chr(10))*1700; print(s+open("input").read()+chr(10)+s,end="")') :
        command('s=(chr(0)*12+" row"+chr(10))*1700; print(s+open("input").read()+chr(10)+s,end="")');
      const second = command('s="".join(chr(0)+str(i).zfill(4) for i in range(6000)); print(s+open("input").read()+s,end="")');
      const [line, ...rest] = (await ask('run_command', first).text()).split('\n');
      const event = JSON.parse(line!.slice(6));
      event.choices[0].delta.tool_calls.push({ index: 1, id: 'tool-b', type: 'function',
        function: { name: 'run_command', arguments: JSON.stringify(second) } });
      return new Response(dataEvent(event) + rest.slice(1).join('\n'), { headers: sseHeaders });
    }
    let pointers: TraceCitation[] = [];
    const result = await simulateCheck(practice.root, 'flash', p.approval, new AbortController().signal, async (_, init) => {
      try {
        const wire = String(init!.body);
        sent.push(Buffer.byteLength(wire));
        assert.ok(sent.at(-1)! + 16384 <= 128000);
        assert.equal(JSON.parse(wire).max_tokens, 16384);
        if (sent.length === 1) return await pair();
        const all = wireMessages(wire).filter(m => m.role === 'tool').map(m => JSON.parse(m.content!));
        const tools = all.slice(-2);
        if (!pointers.length) {
          history.push(all.length - 2);
          assert.equal(tools.length, 2);
          assert.ok(tools.every(v => v.partial && v.exit === 0 && v.field === 'result'));
          // A fixture oracle knows two byte ranges. Count only original
          // spans of the current results, never a brief, statistic or history.
          const seen = tools.map((tool, i) => {
            const start = i === 0 ? 17 * 1700 : 30000;
            const spans = tool.parts ?? tool.samples ?? [tool.head, tool.middle, tool.tail];
            return spans.some((s?: { text?: string; start: number }) => s?.text && s.start <= start &&
              Buffer.from(s.text).subarray(start - s.start, start - s.start + Buffer.byteLength(marker)).toString() === marker);
          });
          visible.push(seen.filter(Boolean).length);
          if (structuredOutput && structuredOutput !== 'runs') {
            assert.equal(tools[0].parts[1].text, marker + '\n');
            if (structuredOutput === true) assert.ok(tools[1].middle.text.includes(marker));
            if (structuredOutput === 'regions' || structuredOutput === 'early') {
              assert.ok(tools[1].samples.some((s: { text: string }) => s.text.includes(marker)));
            }
          }
          pointers = tools.map(({ traceId, version, field }, i) => {
            const start = i === 0 ? 17 * 1700 : 30000;
            return { traceId, version, field, start, end: start + Buffer.byteLength(marker), quote: marker };
          });
          assert.notEqual(pointers[0]!.traceId, pointers[1]!.traceId);
          if (missedOnly) pointers = pointers.filter((_, i) => !seen[i]);
        } else {
          const { text, start, end } = tools.at(-1);
          const expected = pointers.shift()!;
          assert.deepEqual([text, start, end], [expected.quote, expected.start, expected.end]);
          reads++;
        }
        if (pointers.length) {
          const { traceId, version, field, start, end } = pointers[0]!;
          return ask('read_trace', { traceId, version, field, start, end });
        }
        if (visible.length < 3) return await pair();
        return stream(p.model, 'fixture{pass}');
      } catch (e) { fault = e; throw e; }
    }, practice);
    if (fault) throw fault;
    assert.ok(result.ok && !result.pending && !result.memory?.reviews, result.reason);
    assert.equal(result.commands?.length, 6);
    assert.equal(sent.length, 4 + reads);
    const hits = !structuredOutput || structuredOutput === 'runs' ? 0 : structuredOutput === 'blocks' ? 1 : 2;
    assert.deepEqual(visible, [hits, hits, hits]);
    assert.equal(reads, missedOnly ? 6 - 3 * hits : 6);
    const toolsPerTurn=missedOnly ? 4-hits : 4;
    assert.deepEqual(history, [0,toolsPerTurn,2*toolsPerTurn]);
    t.diagnostic(JSON.stringify({ block, missedOnly, structuredOutput, visible, history, reads, bytes: sent.reduce((a, b) => a + b), peak: Math.max(...sent) }));
  });
}

test('T31 staged output variants cannot use each other’s policy or approval', async t => {
  const { freezePolicy } = await import('../src/provider/freeze.js');
  const { policySpec } = await import('../src/provider/plan.js');
  const base = exercise(t);
  const approvals = new Set<string>();
  for (const structuredOutput of variants) {
    const spec = await policySpec('flash', base.capMicros, false, structuredOutput);
    const policyId = freezePolicy(base.root, spec).id;
    const practice = { ...base, policyId, structuredOutput };
    const preview = await previewCheck('flash', practice, base.root);
    assert.equal(spec.outputView?.mode, structuredOutput);
    assert.ok('outputView' in preview);
    assert.deepEqual(preview.outputView, spec.outputView);
    assert.deepEqual(profile('flash', base).body, profile('flash', practice).body);
    approvals.add((await previewCheck('flash', { ...base, structuredOutput })).approval);
    await assert.rejects(previewCheck('flash', { ...practice, structuredOutput: structuredOutput === 'early' ? 'regions' : 'early' }, base.root));
  }
  assert.equal(approvals.size, variants.length);
});

for (const input of ['', '2 4 6', '11 0 -3 5']) {
  test('E1 C02 C03 C04 Pi edits, pages and reuses a failed action’s artifact / ' + input.length, async t => {
    const expected = input.trim().split(/\s+/).reduce((n, s) => n + Number(s), 0) * 2;
    const sample = exercise(t, input, 'fixture{' + expected + '}');
    const practice = { ...sample, capMicros: 2_000_000, offlineWork: true as const };
    const p = await previewCheck('flash', practice);
    const baseline = await previewCheck('flash', sample);
    assert.ok('offlineWork' in p && p.offlineWork.files === 16 && !('offlineWork' in baseline));
    assert.ok(!baseline.tools.includes('edit_file') && p.tools.includes('edit_file'));
    assert.notEqual(baseline.approval, p.approval);
    await assert.rejects(runCheck(sample.root, 'flash', p.approval, '', new AbortController().signal, practice), /mock/);
    const path = 'work/src/calculate.py', data = 'work/tmp/series';
    const code = [
      'import sys',
      'if "prepare" in sys.argv:',
      '    with open("' + data + '","w") as f: f.write(open("input").read())',
      '    raise SystemExit(7)',
      'values = list(map(int,open("' + data + '").read().split()))',
      'print(sum(values) + 1)',
    ].join('\n');
    const ask = (name: string, args: object) => stream(p.model, '', undefined, true, name, args);
    let script = '', original = '', artifact = '', requests = 0, fault: unknown;
    const run = await simulateCheck(practice.root, 'flash', p.approval, new AbortController().signal, async (_, init) => {
      try {
        const wire = String(init!.body);
        assert.ok(Buffer.byteLength(wire) + 16384 <= 128000);
        requests++;
        const prior = requests > 1 ? toolResult(wire) : null;
        const value = () => JSON.parse(prior.result);
        switch (requests) {
          case 1: return ask('write_file', { path, text: code });
          case 2:
            original = script = value().changes[0].version;
            return ask('run_command', { command: 'python3', script: path, version: script, args: ['prepare'], writes: [{ path: data }] });
          case 3:
            assert.equal(prior.exit, 7);
            assert.ok(prior.work.changes[0].incomplete);
            artifact = prior.work.changes[0].version;
            return ask('run_command', { command: 'python3', script: path, version: script });
          case 4:
            assert.equal(Number(prior.result), expected / 2 + 1);
            return ask('edit_file', { path, version: script, find: '+ 1', text: '+ 0' });
          case 5:
            script = value().changes[0].version;
            assert.notEqual(script, original);
            return ask('edit_file', { path, version: original, find: '+ 0', text: 'broken' });
          case 6:
            assert.equal(prior.reason, 'version_conflict');
            return ask('read_file', { path, version: script, line: 6 });
          case 7:
            assert.equal(value().text, 'print(sum(values) + 0)');
            return ask('edit_file', { path, version: script, find: '+ 0', text: '* 2' });
          case 8:
            script = value().changes[0].version;
            return ask('run_command', { command: 'python3', code: 'print(chr(0)*64000)' });
          case 9:
            assert.ok(prior.partial);
            assert.equal(wireMessages(wire).filter(m => m.role === 'tool').length, 8);
            return ask('list_files', {});
          case 10: {
            const files = value().files;
            assert.deepEqual(files.map((f: { version: string }) => f.version), [script, artifact]);
            return ask('read_file', { path, version: original });
          }
          case 11:
            assert.ok(prior.work.historical);
            assert.equal(value().text, code);
            return ask('run_command', { command: 'python3', script: path, version: script });
          case 12:
            assert.equal(prior.exit, 0);
            return ask('ctf_submit', { candidate: 'fixture{' + prior.result.trim() + '}' });
          default: throw new Error('unexpected request');
        }
      } catch (error) { fault = error; throw error; }
    }, practice);
    if (fault) throw fault;
    assert.equal(run.requests, 12, run.reason + ' ' + requests);
    const events=localEvents(dirname(run.localTrace.file),run.trialId);
    assert.ok(!events.some(e=>e.type==='compaction'));
    assert.ok(run.observations.some(o=>o.outputPages?.length));
    const versions=events.filter(e=>e.type==='tool_result').flatMap(e=>e.delta?.files ?? []);
    assert.equal(Buffer.from(versions.find(v=>v.version===original).data,'base64').toString(),code);
    assert.equal(Buffer.from(versions.find(v=>v.version===script).data,'base64').toString(),code.replace('+ 1','* 2'));
    assert.equal(versions.find(v=>v.version===artifact).incomplete,true);
    assert.ok(events.some(e=>e.type==='execution' && e.exit===7));
    assert.ok(events.some(e=>e.type==='execution' && e.output==='\0'.repeat(64000)+'\n'));
    assert.ok(events.some(e=>e.type==='tool_start' && e.args.code==='print(chr(0)*64000)'));
    assert.equal(events.filter(e=>e.type==='request').length,12);
    assert.equal(events.filter(e=>e.type==='settlement').length,12);
    assert.ok(run.ok && run.cleanup === 'released' && !run.pending && !run.memory?.reviews);
    assert.ok(run.tools?.every(e => e.state === 'done'));
  });
}

test('W01 W05 Pi distinguishes byte quota refusal from a completed command, success or failure', async t => {
  const practice = { ...exercise(t), capMicros: 4_000_000, offlineWork: true as const };
  const p = await previewCheck('flash', practice);
  const paths = Array.from({ length: 16 }, (_, i) => 'work/f' + i);
  let writes: { path: string; version?: string }[] = paths.map(path => ({ path }));
  let turn = 0, fault: unknown;
  const cmd = (code: string, targets = writes) => stream(p.model, '', undefined, true, 'run_command',
    { command: 'python3', code, writes: targets });
  const result = await simulateCheck(practice.root, 'flash', p.approval, new AbortController().signal, async (_, init) => {
    try {
      turn++;
      const prior = turn > 1 ? toolResult(String(init!.body)) : null;
      if (turn >= 2 && turn <= 5) {
        assert.equal(prior.work.publication, 'committed');
        writes = prior.work.changes.map(({ path, version }: { path: string; version: string }) => ({ path, version }));
      }
      if (turn <= 4) return cmd('for i in range(16): open("work/f"+str(i),"wb").write(bytes([' + turn + '])*65536)');
      if (turn === 6 || turn === 7) {
        assert.equal(prior.exit, turn === 6 ? 0 : 7);
        assert.equal(prior.reason, null);
        assert.equal(prior.result.trim(), 'measurement=42');
        assert.equal(prior.work.publication, 'not_committed');
        assert.equal(prior.work.reason, 'history_limit');
      }
      if (turn === 5 || turn === 6)
        return cmd('open("work/f0","wb").write(b"a");print("measurement=42");raise SystemExit(' +
          (turn === 5 ? 0 : 7) + ')', [writes[0]!]);
      if (turn === 7) return cmd('print(len(open("work/f0","rb").read()))', []);
      assert.equal(prior.result.trim(), '65536');
      return stream(p.model, 'fixture{pass}');
    } catch (e) { fault = e; throw e; }
  }, practice);
  if (fault) throw fault;
  assert.ok(result.ok && result.requests === 8, result.reason);
  const { DatabaseSync } = await import('node:sqlite');
  using db = new DatabaseSync(join(practice.root, 'check-' + p.approval, 'evidence.sqlite'), { readOnly: true });
  const records = db.prepare("SELECT details FROM ev_events WHERE name='work_settled' ORDER BY seq").all()
    .map(r => JSON.parse(String(r.details)));
  assert.equal(records.length, 7);
  assert.deepEqual(records.slice(4, 6).map(r => [r.exit, r.publication, r.publicationReason]),
    [[0, 'not_committed', 'history_limit'], [7, 'not_committed', 'history_limit']]);
  assert.equal(records.filter(r => r.snapshot).length, 4);
  assert.equal(result.commands?.length, 7);
  assert.deepEqual(result.commands!.map(c => [Reflect.get(c, 'exit'), Reflect.get(c, 'publication'),
    Reflect.get(c, 'publicationReason')]), records.map(r => [r.exit, r.publication, r.publicationReason]));
});

test('W09 large sibling file reads remain valid JSON, remainder read by pinned file version', async t => {
  const practice = { ...exercise(t), capMicros: 2_000_000, offlineWork: true as const };
  const p = await previewCheck('flash', practice);
  const path = 'work/data';
  const ask = (name: string, args: object) => stream(p.model, '', undefined, true, name, args);
  let turn = 0, version = '', prefix = '', fault: unknown;
  const run = await simulateCheck(practice.root, 'flash', p.approval, new AbortController().signal, async (_, init) => {
    try {
      turn++;
      const wire = String(init!.body);
      assert.ok(Buffer.byteLength(wire) + 16384 <= 128000);
      if (turn === 1) return ask('write_file', { path, text: '\0'.repeat(2000) });
      if (turn === 2) {
        version = JSON.parse(toolResult(wire).result).changes[0].version;
        const [line, ...rest] = (await ask('read_file', { path, version }).text()).split('\n');
        const event = JSON.parse(line!.slice(6));
        const calls = event.choices[0].delta.tool_calls;
        for (let index = 1; index < 10; index++) calls.push({ ...calls[0], id: 'sibling' + index, index });
        return new Response(dataEvent(event) + rest.slice(1).join('\n'), { headers: sseHeaders });
      }
      if (turn === 3) {
        const replies = wireMessages(wire).filter(m => m.role === 'tool');
        assert.equal(replies.length,11);
        const results = replies.slice(1).map(m => JSON.parse(JSON.parse(m.content!).result));
        assert.equal(results.length, 10);
        for (const row of results) {
          assert.equal(row.version, version);
          assert.ok(row.text.length && row.text.length === row.end && row.partial && row.read === 'read_file');
        }
        prefix = results[0].text;
        return ask('read_file', { path, version, start: results[0].end, end: 2000 });
      }
      assert.equal(prefix + JSON.parse(toolResult(wire).result).text, '\0'.repeat(2000));
      return stream(p.model, 'fixture{pass}');
    } catch (e) { fault = e; throw e; }
  }, practice);
  if (fault) throw fault;
  assert.ok(run.ok && run.requests === 4, run.reason);
});

for (const corrupt of [false, true]) {
  test('W04 W10 rebind the Pi worker after SIGKILL, verify manifest before dispatch / corrupt=' + corrupt, async t => {
    const { spawnSync } = await import('node:child_process');
    const { fileURLToPath } = await import('node:url');
    const { DatabaseSync } = await import('node:sqlite');
    const { previousExecution, resumeWorker } = await import('../src/runtime/recovery.js');
    const { releaseRegistered } = await import('../src/runtime/workspace.js');
    const { EvidenceStore } = await import('../src/evidence/store.js');
    const { SolverMemory } = await import('../src/evidence/session.js');
    const { diagnosticAdapter } = await import('../src/provider/adapter.js');
    const { Calls } = await import('../src/runtime/calls.js');
    const { executeBranch } = await import('../src/runtime/loop.js');
    const { digest } = await import('../src/runtime/policy.js');
    const { identify } = await import('../src/identity.js');
    const practice = { ...exercise(t, '15 27'), capMicros: 2_000_000, offlineWork: true as const, workIndex: true as const };
    const child = spawnSync(process.execPath, [fileURLToPath(new URL('./work-pi-crash.js', import.meta.url)), practice.root],
      { encoding: 'utf8', timeout: 10000 });
    assert.equal(child.signal, 'SIGKILL', child.stderr);
    const p = await previewCheck('flash', practice);
    const plan = profile('flash', practice);
    const dir = join(practice.root, 'check-' + p.approval);
    const db = join(practice.root, 'practice.sqlite');
    using sql = new DatabaseSync(db, { readOnly: true });
    const job = String(sql.prepare('SELECT job FROM rt_workers').get()!.job);
    const book = new Ledger(db);
    const store = new EvidenceStore(join(dir, 'evidence.sqlite'));
    using cleanup = new DisposableStack();
    cleanup.defer(() => { assert.ok(releaseRegistered(book, job, dir)); book.close(); store.close(); });
    const { state, workspace: ws } = previousExecution(book, job, 1, dir);
    assert.ok(ws && state.rounds === 1);
    const before = book.attempts(job);
    const old = book.effects(job)[0]!;
    if (corrupt) {
      const { chmodSync } = await import('node:fs');
      const path = join(ws.root, 'versions', old.work!.commit!.hash);
      chmodSync(path, 0o600); writeFileSync(path, '{}'); chmodSync(path, 0o400);
    }
    const identity = digest([await identify(p.tools), p]);
    const resumed = resumeWorker(book, state.active, { task: plan.task, workspace: ws, identity, stopped: true,
      now: Date.now(), isolated: () => true, reconstruct: true });
    if (corrupt) {
      assert.notEqual(resumed.decision, 'resume');
      assert.deepEqual(book.attempts(job), before);
      return;
    }
    assert.equal(resumed.decision, 'resume', resumed.reasons.join(','));
    assert.deepEqual(resumed.tools, ['write_file']);
    const binding = resumed.binding;
    let count = 0, accepted = false;
    const adapter = diagnosticAdapter(plan, key, [], async (_, init) => {
      count++;
      if (count === 1) return stream(p.model, '', undefined, true, 'ask_memory', { id: old.id });
      const last = toolResult(String(init!.body));
      if (count === 2) {
        assert.equal(last.work[0].snapshot, old.work!.commit!.hash);
        return stream(p.model, '', undefined, true, 'list_files', {});
      }
      if (count === 3) {
        const file = JSON.parse(last.result).files[0];
        return stream(p.model, '', undefined, true, 'run_command', { command: 'python3', script: file.path, version: file.version });
      }
      return stream(p.model, last.result.trim());
    });
    const calls = new Calls(book, binding, adapter);
    const memory = new SolverMemory(store, { trialId: state.plan.trial, workerId: binding.worker, jobId: job,
      branchId: binding.branch, workspace: ws.generation, runId: 'rebound', work: { book, binding },
      active: () => book.active(binding).ok, simulated: true, retainUntil: state.plan.judgeAt, intentView: true });
    try {
      const run = await executeBranch({ calls, memory, task: plan.task, config: plan.config, workspace: ws,
        recoveredTools: resumed.tools,
        submit: s => { accepted = s === '42'; return accepted ? 'accepted' : 'rejected'; }, receive: () => accepted });
      assert.ok(accepted, run.cause + ' ' + count);
      assert.equal(count, 4);
      assert.equal(book.effects(job).filter(e => e.kind === 'write_file').length, 1);
      assert.equal(book.state(job).rounds, 5);
      assert.equal(book.attempts(job).length, 5);
    } finally { await calls.retire(); memory.close(); }
  });
}

test('W08 Pi links an open goal to historical artifacts across edits and two authorized native compactions', async t => {
  const base = { ...exercise(t), capMicros: 4_000_000, offlineWork: true as const, allowCompaction:true };
  const practice = { ...base, workIndex: true as const };
  const p = await previewCheck('flash', practice);
  assert.notEqual((await previewCheck('flash', base)).approval, p.approval);
  assert.throws(() => profile('flash', { ...exercise(t), workIndex: true }), /requires offline work/);
  const ask = (name: string, args: object) => stream(p.model, '', undefined, true, name, args);
  const path = 'work/calc.py', output = 'work/data';
  const script = 'open("work/data","w").write(str(n))\nraise SystemExit(7)';
  let goal: { id: string; rev: number }, first = '', version = '', artifact = '', action = '';
  let turn = 0, fault: unknown;
  const run = await simulateCheck(practice.root, 'flash', p.approval, new AbortController().signal, async (_, init) => {
    try {
      const wire = String(init!.body);
      if (!JSON.parse(wire).tools) return reviewStream(p.model,false,'prior attempts retained in the work ledger');
      assert.ok(Buffer.byteLength(wire) + 16384 <= 128000);
      if (++turn === 1) return ask('run_command', { command: 'python3', code: 'print("blue")' });
      const prev = toolResult(wire);
      if (turn === 2) return ask('propose_note', { kind: 'observe', citation: { traceId: prev.traceId,
        version: prev.version, field: 'result', start: 0, end: 4, quote: 'blue' } });
      if (turn === 3) return ask('propose_note', { kind: 'intent', goal: '核对中间文件', basis: [{ id: prev.id, rev: prev.rev }] });
      if (turn === 4) {
        goal = { id: prev.id, rev: prev.rev };
        return ask('write_file', { path, goal, text: 'n=0\n' + script });
      }
      if (turn <= 50) {
        const file = prev.work.changes[0];
        if (turn === 5) first = file.version;
        else assert.equal(file.derivedFrom, version);
        version = file.version;
        if (turn < 50) return ask('edit_file', { path, goal, version, find: 'n=' + (turn - 5), text: 'n=' + (turn - 4) });
        return ask('run_command', { command: 'python3', script: path, version, writes: [{ path: output }], goal });
      }
      if (turn === 51) {
        assert.equal(prev.exit, 7);
        artifact = prev.work.changes[0].version;
        action = prev.work.changes[0].action;
      }
      if (turn === 51 || turn === 54) return ask('run_command', { command: 'python3', code: 'print("w"*64000)' });
      if (turn === 52 || turn === 55) {
        const kept=wireMessages(wire).filter(m => m.role === 'tool').length;
        assert.ok(kept>=1 && kept<turn-1 && wire.includes('prior attempts retained in the work ledger'));
        assert.ok(wire.includes('历史尝试') && wire.includes('可能不完整') && wire.includes(artifact) && wire.includes(goal.id));
        return ask('ask_memory', { id: turn === 52 ? goal.id : action, limit: 1 });
      }
      if ([53, 54, 56].includes(turn)) {
        const attempt = prev.work[0];
        if (turn === 53) assert.equal(prev.intents[0].state, 'open');
        assert.deepEqual(attempt.index.goal, goal);
        assert.equal(attempt.index.scriptVersion, version);
        assert.deepEqual(attempt.index.changes, [{ kind: 'added', version: artifact, incomplete: true }]);
        assert.ok(attempt.inputs.length && attempt.historical && attempt.snapshot);
        assert.equal(attempt.exit, 7);
        assert.equal(attempt.action, action);
        if (turn === 53) return ask('ask_memory', { id: artifact });
      }
      if (turn === 56) return ask('read_file', { path: output, version: artifact });
      if (turn === 57) {
        assert.equal(JSON.parse(prev.result).text, '45');
        return ask('read_file', { path, version: first });
      }
      assert.equal(prev.work.historical, true);
      assert.equal(JSON.parse(prev.result).text, 'n=0\n' + script);
      return stream(p.model, 'fixture{pass}');
    } catch (e) { fault = e; throw e; }
  }, practice);
  if (fault) throw fault;
  const summaries=run.observations.filter(o=>o.purpose==='compression');
  assert.ok(run.ok && turn===58 && run.requests === turn+summaries.length, JSON.stringify([turn, run.reason, run.requests]));
  assert.equal(summaries.length,2);
  assert.equal(localEvents(dirname(run.localTrace.file),run.trialId).filter(e=>e.type==='compaction_committed').length,2);
});

for (const [label, source, display] of [
  ['control', 'hello', 'hello'],
  ['quoted', 'token="synthetic_value"', 'token=[MODE-REDACTED]'],
  ['expanded', 'token=42', 'token=[MODE-REDACTED]'],
  ['siblings', 'token=42 ' + '\0'.repeat(1991), 'token=[MODE-REDACTED] ' + '\0'.repeat(1991)],
] as const) {
  test('A file disclosure, structured paging and history / ' + label, async t => {
    const practice = { ...exercise(t), capMicros: 2_000_000, offlineWork: true as const };
    const p = await previewCheck('flash', practice);
    const ask = (name: string, args: object) => stream(p.model, '', undefined, true, name, args);
    const path = 'work/note', siblings = label === 'siblings';
    let turn = 0, version = '', first = '', traceId = '', writeTrace = '', fault: unknown;
    const run = await simulateCheck(practice.root, 'flash', p.approval, new AbortController().signal, async (_, init) => {
      try {
        const wire = String(init!.body);
        assert.ok(Buffer.byteLength(wire) + 16384 <= 128000);
        if (++turn === 1) return ask('write_file', { path, text: source });
        if (turn === 2) {
          assert.ok(!wire.includes('synthetic_value'));
          writeTrace = toolResult(wire).traceId;
          version = toolResult(wire).work.changes[0].version;
          const read = ask('read_file', { path, version });
          if (!siblings) return read;
          const [line, ...rest] = (await read.text()).split('\n');
          const event = JSON.parse(line!.slice(6));
          const calls = event.choices[0].delta.tool_calls;
          for (let index = 1; index < 10; index++) calls.push({ ...calls[0], id: 'page' + index, index });
          return new Response(dataEvent(event) + rest.slice(1).join('\n'), { headers: sseHeaders });
        }
        if (turn === 3) {
          const results = wireMessages(wire).filter(m => m.role === 'tool').map(m => JSON.parse(m.content!)).slice(siblings ? -10 : -1);
          assert.equal(results.length, siblings ? 10 : 1);
          traceId = results[0].traceId;
          for (const r of results) {
            const page = JSON.parse(r.result);
            assert.equal(page.version, version);
            assert.equal(page.start, 0);
            if (label !== 'control') assert.equal(page.displayBytes, Buffer.byteLength(page.text));
            assert.equal(page.partial, siblings);
            assert.equal(page.text, siblings ? display.slice(0, page.end + 13) : display);
          }
          assert.ok(!wire.includes('synthetic_value'));
          if (label === 'quoted') assert.ok(wireMessages(wire).some(m =>
            m.role === 'user' && m.content?.includes('[MODE-REDACTED]')));
          const page = JSON.parse(results[0].result);
          first = page.text;
          if (siblings) return ask('read_file', { path, version, start: page.end, end: 2000 });
          assert.equal(page.end, Buffer.byteLength(source));
          return ask('ask_memory', { id: traceId });
        }
        assert.ok(!wire.includes('synthetic_value'));
        if (siblings) assert.equal(first + JSON.parse(toolResult(wire).result).text, display);
        else if (turn === 4) {
          const slices = toolResult(wire).slices;
          assert.ok(slices.some((s: { quote: string }) => s.quote.includes(display)));
          if (label === 'quoted') return ask('read_file', { path, version, start: 7, end: 22 });
        } else if (turn === 5) {
          assert.equal(JSON.parse(toolResult(wire).result).text, '[MODE-REDACTED]');
          return ask('ask_memory', { id: writeTrace });
        } else {
          const args = toolResult(wire).slices.find((s: { field: string }) => s.field === 'arguments');
          assert.equal(JSON.parse(args.quote).text, display);
        }
        return stream(p.model, 'fixture{pass}');
      } catch (error) { fault = error; throw error; }
    }, practice);
    if (fault) throw fault;
    assert.ok(run.ok, run.reason);
  });
}

for (const mode of ['normal', 'cancel', 'unknown'] as const) {
  test('B command audit between observation and publication / ' + mode, async t => {
    const practice = { ...exercise(t), capMicros: 2_000_000, offlineWork: true as const };
    const preview = await previewCheck('flash', practice);
    const signal = new AbortController();
    const notice = Ledger.prototype.notice;
    let seen = 0, job = '', turns = 0;
    t.mock.method(Ledger.prototype, 'notice', function (this: Ledger, ...args: Parameters<typeof notice>) {
      notice.apply(this, args);
      if (args[1] !== 'command') return;
      job = args[0].job;
      seen++;
      if (mode === 'cancel') signal.abort();
      if (mode === 'unknown') throw new Error('Interrupted after recording command');
    });
    const run = await simulateCheck(practice.root, 'flash', preview.approval, signal.signal, async () => {
      if (++turns === 1) return stream(preview.model, '', undefined, true, 'run_command', {
        command: 'python3', code: 'open("work/data","w").write("partial"); print("measured"); raise SystemExit(7)',
        writes: [{ path: 'work/data' }],
      });
      return stream(preview.model, 'fixture{pass}');
    }, practice);
    assert.equal(seen, 1);
    assert.equal(turns, mode === 'normal' ? 2 : 1);
    assert.equal(run.commands?.length, 1);
    const report = run.commands![0] as { exit: number; bytes: number; publication: string; action: string };
    assert.deepEqual([report.exit, report.bytes], [7, 9]);
    const book = new Ledger(run.database, Date.now, true);
    try {
      const e = book.effects(job).find(x => x.id === report.action)!;
      assert.equal(e.state, mode === 'normal' ? 'done' : 'started');
      assert.equal(!!e.work?.commit, mode === 'normal');
      const { DatabaseSync } = await import('node:sqlite');
      using db = new DatabaseSync(join(practice.root, 'check-' + preview.approval, 'evidence.sqlite'), { readOnly: true });
      assert.equal(db.prepare("SELECT COUNT(*) n FROM ev_events WHERE name='work_settled'").get()!.n,
        mode === 'normal' ? 1 : 0);
      assert.equal(report.publication, mode === 'normal' ? 'committed' : 'unknown');
      const raw = book.events(job).find(x => x.name === 'command')!.details;
      assert.equal(Reflect.get(raw, 'publication'), 'unknown');
    } finally { book.close(); }
  });
}

for (const goal of [false, true]) for (const index of [false, true]) {
  test('C visible-only continuation / goal=' + goal + ' index=' + index, async t => {
    const { spawnSync } = await import('node:child_process');
    const { fileURLToPath } = await import('node:url');
    const { DatabaseSync } = await import('node:sqlite');
    const { createPublicKey } = await import('node:crypto');
    const { candidateDigest } = await import('../src/judging.js');
    const { verifyReceipt } = await import('../src/receipt.js');
    const { localJudge } = await import('../src/provider/judge.js');
    const { previousExecution, resumeWorker } = await import('../src/runtime/recovery.js');
    const { releaseRegistered } = await import('../src/runtime/workspace.js');
    const { loadWork } = await import('../src/runtime/work.js');
    const { EvidenceStore } = await import('../src/evidence/store.js');
    const { SolverMemory } = await import('../src/evidence/session.js');
    const { diagnosticAdapter } = await import('../src/provider/adapter.js');
    const { Calls } = await import('../src/runtime/calls.js');
    const { executeBranch } = await import('../src/runtime/loop.js');
    const { digest } = await import('../src/runtime/policy.js');
    const { identify } = await import('../src/identity.js');
    const { visibleAction } = await import('./visible-work.js');

    // Oracle uses integer arithmetic over the original inputs, independently
    // of the Python program, partitioning scheme and work directory.
    const input = Array.from({ length: 337 }, (_, i) => (i * 103 + 19) % 811 - 405);
    const expected = input.reduce((n, x) => n + BigInt(x) ** 2n, 0n);
    const fixture = exercise(t, input.join('\n'), 'fixture{' + expected + '}',
      '求附件中所有整数的平方和，按 fixture{N} 提交，N 为十进制结果。');
    const practice = { ...fixture, capMicros: 2_000_000, offlineWork: true as const, ...(index && { workIndex: true as const }) };
    const child = spawnSync(process.execPath, [fileURLToPath(new URL('./visible-setup.js', import.meta.url)),
      practice.root, goal ? 'on' : 'off', index ? 'on' : 'off'], { encoding: 'utf8', timeout: 30000 });
    assert.equal(child.signal, 'SIGKILL', child.stderr);
    const plan = profile('flash', practice);
    const p = await previewCheck('flash', practice);
    const dir = join(practice.root, 'check-' + p.approval);
    const db = join(practice.root, 'practice.sqlite');
    using sql = new DatabaseSync(db, { readOnly: true });
    const job = String(sql.prepare('SELECT job FROM rt_workers').get()!.job);
    const book = new Ledger(db);
    const store = new EvidenceStore(join(dir, 'evidence.sqlite'));
    using cleanup = new DisposableStack();
    cleanup.defer(() => { assert.ok(releaseRegistered(book, job, dir)); book.close(); store.close(); });
    const { state, workspace: ws } = previousExecution(book, job, 1, dir);
    assert.ok(ws);
    const identity = digest([await identify(p.tools), p]);
    const resumed = resumeWorker(book, state.active, { task: plan.task, workspace: ws, identity, stopped: true,
      now: Date.now(), isolated: () => true, reconstruct: true });
    assert.equal(resumed.decision, 'resume', resumed.reasons.join(','));
    const binding = resumed.binding;
    assert.ok(resumed.tools?.length);
    const judge = localJudge('flash', plan.material!.directory);
    let verdict: boolean | undefined, fault: unknown;
    // The observer is write-only during model decisions. The fake supplier
    // never receives these records, runtime state, database or goal/index flags.
    const observations: { wire: string; choice: ReturnType<typeof visibleAction> }[] = [];
    const adapter = diagnosticAdapter(plan, key, [], async (_, init) => {
      try {
        const wire = String(init!.body);
        const choice = visibleAction(wire);
        observations.push({ wire, choice });
        if (observations.length > 12) throw new Error('Repeated synthetic action');
        return stream(JSON.parse(wire).model, '', undefined, true, choice.name, choice.args);
      } catch (e) { fault = e; throw e; }
    });
    const calls = new Calls(book, binding, adapter);
    const memory = new SolverMemory(store, { trialId: state.plan.trial, workerId: binding.worker, jobId: job,
      branchId: binding.branch, workspace: ws.generation, runId: 'visible', work: { book, binding },
      active: () => book.active(binding).ok, simulated: true, retainUntil: state.plan.judgeAt,
      rangeReads: true, queryRoom: adapter.queryRoom, intentView: plan.config.intentView });
    try {
      const run = await executeBranch({ calls, memory, task: plan.task, config: plan.config, workspace: ws,
        recoveredTools: resumed.tools,
        submit(candidate, origin) {
          const decision = judge.decide({ trialId: state.plan.trial, id: origin.action, submittedAt: Date.now(),
            digest: candidateDigest(candidate) }, candidate);
          verdict = verifyReceipt(decision, createPublicKey(judge.identity.publicKey)) && decision.receipt.verdict === 'accepted';
          return verdict ? 'accepted' : 'rejected';
        }, receive: () => verdict !== undefined });
      if (fault) throw fault;

      // Resolve ground truth only after all model choices have finished.
      const { files, past } = loadWork(ws, book.workState(binding, state.workspace));
      const program = [...files.values()].find(f => f.path.endsWith('.py'))!;
      const artifact = [...files.values()].find(f => f.path.endsWith('.json'));
      const first = observations[0]!.wire;
      const choices = observations.map(o => o.choice);
      const commands = choices.filter(c => c.name === 'run_command');
      const versions = choices.filter(c => c.name === 'read_file' || c.args.script !== undefined);
      const stale = versions.filter(c => files.get(String(c.args.path ?? c.args.script))?.version !== c.args.version);
      const pages = observations.filter(({ wire }) => {
        const last = wireMessages(wire).findLast(m => m.role === 'tool');
        return last && JSON.parse(last.content!).partial;
      });
      assert.deepEqual(observations.map(o=>wireMessages(o.wire).filter(m=>m.role==='tool').length),
        observations.map((_,i)=>i));
      const recovered = commands.some(c => c.args.version === program.version && c.args.script === program.path);
      const reused = !!artifact && versions.some(c => c.args.version === artifact.version);
      const repeats = commands.length - new Set(commands.map(c => digest(c.args))).size;
      const lookup = observations.some(({ wire }) => wireMessages(wire).some(m => m.role === 'tool' &&
        JSON.parse(m.content!).work?.[0]?.index?.changes?.some((f: { version: string }) => f.version === program.version)));
      t.diagnostic(JSON.stringify({ goal, index, rounds: book.state(job).rounds, firstPath: first.includes(program.path),
        firstVersion: first.includes(program.version), firstAction: first.includes(program.action),
        requestsAfterRestart: choices.length, pages: pages.length, recovered, reused, lookup,
        stale: stale.length, repeats, passed: verdict === true, cause: run.cause }));
      assert.equal(past.size, 26);
      assert.equal(book.effects(job).filter(e => e.kind === 'edit_file').length, 24);
      assert.equal(book.effects(job).filter(e => e.kind === 'write_file').length, 1);
      assert.equal(book.commands(job).length, 2);
      assert.equal(pages.length, 2);
      assert.ok(recovered && reused);
      assert.equal(stale.length, 0);
      assert.equal(repeats, 0);
      assert.equal(verdict, true);
    } finally { await calls.retire(); memory.close(); }
  });
}

import { chmodSync, realpathSync } from 'node:fs';
import { DatabaseSync as PersonalDatabase } from 'node:sqlite';
import { freezePersonal, previewPersonal } from '../src/provider/personal.js';
import { simulatePersonal } from '../src/provider/check.js';
import { digest as payloadDigest } from '../src/runtime/policy.js';

async function personalPair(t: TestContext) {
  const dir = join(realpathSync(root(t)), 'pair');
  const { id } = await freezePersonal(dir);
  const preview = await previewPersonal(id, dir);
  return { dir, id, preview, signal: new AbortController().signal };
}

test('personal sol freezes only two local cases and binds both inputs and private judges', async t => {
  const { dir, id, preview, signal } = await personalPair(t);
  assert.equal(preview.pairMicros, 1_000_000);
  assert.deepEqual(preview.cases.map(c => c.recovery), [false, true]);
  for (const p of preview.cases) {
    assert.equal(p.collection, 'personal-synthetic');
    assert.equal(p.capMicros, 500000);
    assert.deepEqual(p.price, { input: 800, output: 4000, cacheRead: 40, cacheWrite: 2000, unit: 7000 });
    assert.equal(p.firstOutput, 16384);
    assert.equal(p.workIndex, true);
    assert.equal(p.responseLimits !== undefined, true);
    assert.ok(p.offlineWork && !p.offlineWork.network && 'memoryAgent' in p && p.memoryAgent && p.intentView);
    const full = upperBound(p.price, p.firstInputCeiling, p.firstOutput).micros;
    assert.ok(full < p.capMicros);
    assert.equal(outputAllowance(p.price, p.firstInputCeiling, p.firstOutput, full), p.firstOutput);
    assert.ok(outputAllowance(p.price, p.firstInputCeiling, p.firstOutput, full - 1) < p.firstOutput);
  }
  let sent = 0;
  const mock = async () => { sent++; throw new Error('unexpected'); };
  await assert.rejects(freezePersonal(dir));
  await assert.rejects(simulatePersonal(dir, id, 'build', signal, globalThis.fetch));
  await assert.rejects(simulatePersonal(dir, 'a'.repeat(64), 'resume', signal, mock));
  await assert.rejects(simulatePersonal(dir, id, 'extra' as 'resume', signal, mock));
  await assert.rejects(simulatePersonal(dir, id, 'build', AbortSignal.abort(), mock));
  for (const target of ['records.tsv', 'task.json', 'private/expected.sha256']) {
    const path = join(dir, 'resume', target);
    const original = readFileSync(path);
    chmodSync(path, 0o600);
    writeFileSync(path, target === 'task.json' ? JSON.stringify({ ...JSON.parse(original.toString()), prompt: 'changed' })
      : target.endsWith('sha256') ? '0'.repeat(64) : 'changed');
    await assert.rejects(simulatePersonal(dir, id, 'build', signal, mock));
    writeFileSync(path, original);
  }
  assert.equal(sent, 0);
});

const stockProgram = `import csv, collections, hashlib
latest = {}
for r in csv.DictReader(open('input'), delimiter='\\t'):
    i = int(r['id'])
    if i not in latest or int(latest[i]['rev']) < int(r['rev']):
        latest[i] = r
lines = []
for d in range(12):
    batches = collections.deque()
    sent = missing = 0
    for i in sorted(latest):
        r = latest[i]
        if int(r['depot']) != d: continue
        n = int(r['qty'])
        if r['op'] == 'I':
            batches.append([n, int(r['price'])])
        elif r['op'] == 'O':
            while n and batches:
                b = batches[0]
                take = min(b[0], n)
                sent += take*b[1]
                n -= take
                b[0] -= take
                if not b[0]: batches.popleft()
            missing += n
    lines.append(','.join(map(str,[d,sum(n for n,p in batches),sum(n*p for n,p in batches),sent,missing])))
print('fixture{'+hashlib.sha256(('\\n'.join(lines)+'\\n').encode()).hexdigest()+'}')
`;
const stationProgram = `import json, hashlib
lines = []
for i,row in enumerate(json.load(open('work/intervals.json'))):
    p = [0]
    for x in row: p.append(p[-1]+x)
    scores = [p[x+5]-p[x] for x in range(len(row)-4)]
    total,a,b = min((-(scores[x]+scores[y]),x,y) for y in range(5,len(scores)) for x in range(y-4))
    lines.append(f'{i},{a},{b},{-total}\\n')
print('fixture{'+hashlib.sha256(''.join(lines).encode()).hexdigest()+'}')
`;

test('personal sol uses Pi Responses, real sandbox, checkpoint, local verdicts and one shared pair account', async t => {
  const { dir, id, preview, signal } = await personalPair(t);
  for (const p of preview.cases) {
    const sent: string[] = [];
    const result = await simulatePersonal(dir, id, p.kind, signal, async (url, init) => {
      const wire = String(init!.body);
      sent.push(wire);
      const call = (name: string, args: object) => responseStream(p.model, name, args);
      if (sent.length === 1) {
        if (String(url) !== p.url || init!.redirect !== 'error' ||
            new Headers(init!.headers).get('Authorization') !== 'Bearer ' + key) throw new Error('wrong recipient');
        return p.recovery ? call('list_files', {}) : call('write_file', { path: 'work/calc.py', text: stockProgram });
      }
      if (sent.length === 2) {
        const payload = JSON.parse(toolResult(wire).result);
        if (p.recovery) {
          if (!payload.files.some((f: {path: string}) => f.path === 'work/intervals.json')) throw new Error('unavailable');
          return call('run_command', { command: 'python3', code: stationProgram });
        }
        return call('run_command', { command: 'python3', script: 'work/calc.py', version: payload.changes[0].version });
      }
      if (sent.length === 3) return call('ctf_submit', { candidate: String(toolResult(wire).result).trim() });
      throw new Error('extra call');
    });
    assert.equal(result.ok, true, JSON.stringify([p.kind, result.reason, result.observations, result.experiment]));
    assert.equal(result.cleanup, 'released');
    assert.equal(result.rounds, 3);
    assert.equal(result.memory!.reviews, 0);
    assert.equal(result.experiment!.committedSetup, p.recovery ? 2 : 0);
    assert.equal(result.experiment!.restored, p.recovery);
    assert.deepEqual(result.experiment!.verdicts, ['accepted']);
    assert.equal(sent.length, 3);
    const first = JSON.parse(sent[0]!);
    assert.equal(payloadDigest(first), p.payload);
    assert.ok(first.stream && !first.store && first.max_output_tokens === 16384 && first.model === 'gpt-6.2-sol');
    assert.deepEqual(first.tools.map((f: {name: string}) => f.name), p.tools);
    assert.doesNotMatch(sent[0]!, /aggregate\.py|intervals\.json|resumed|expected\.sha256|请自主求解这道公开练习/);
    assert.ok(sent.every(s => !s.includes(key) && !s.includes('private/expected')));
    assert.equal(result.heldMicros, 0);
    assert.equal(result.tariffCeilingMicros, 3 * charge(p.price, { input: 62, output: 13, cacheRead: 20, cacheWrite: 0 }).micros);
    await assert.rejects(simulatePersonal(dir, id, p.kind, signal, async () => { throw new Error('replay'); }), /EEXIST/);
  }
  using db = new PersonalDatabase(join(dir, 'practice.sqlite'), { readOnly: true });
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM rt_family').get()!.n, 0);
  const rows = db.prepare('SELECT data FROM rt_workers').all();
  assert.equal(rows.length, 2);
  for (const row of rows) {
    const { plan } = JSON.parse(String(row.data));
    assert.equal(plan.global, id);
    assert.equal(plan.limits.global.micros, 1000000);
    assert.equal(plan.limits.job.micros, 500000);
    assert.equal(plan.limits.batch.micros, 500000);
    assert.deepEqual(plan.grants.map((g: {purpose:string}) => g.purpose), ['main','review']);
  }
});

test('personal sol preserves charged calls and unknown reservations without retry', async t => {
  const { dir, id, signal } = await personalPair(t);
  let n = 0;
  const r = await simulatePersonal(dir, id, 'build', signal, async () =>
    ++n === 1 ? responseStream('gpt-6.2-sol', 'ctf_submit', { candidate: 'invalid' }) : new Response('', {status:502}));
  assert.equal(n, 2);
  assert.equal(r.pending, 1);
  assert.equal(r.experiment!.knownMicros, r.billing![0]!.micros);
  assert.ok(r.heldMicros > 0 && r.heldMicros + r.experiment!.knownMicros <= 500000);
  assert.ok(!r.ok && !r.candidateAccepted);
  assert.equal(r.cleanup, 'released');
  assert.deepEqual(r.experiment!.verdicts, ['rejected']);
  assert.equal(r.billedAmount, null);
});

for (const count of [2, 3]) test((count === 3 ? 'public trio' : 'personal sol') +
    ' independent accounts hit the exact hard cap including review', async t => {
  const { scope, lab } = await import('./runtime-lab.js');
  const frozen = count === 3 ? await publicLab(t).then(async ({ dir, id, ids }) => {
    const { approval } = await selectTrio(id, ids, dir);
    const c = await authorizeTrio(id, approval, 1, dir);
    return { price: c.preview.price, total: (await import('../src/provider/trio.js')).trioMicros };
  }) : await personalPair(t).then(({ preview }) => ({ price: preview.cases[0]!.price, total: preview.pairMicros }));
  assert.equal(frozen.total, count * 500000);
  function budget(name: string) {
    const p = scope(name);
    p.price = frozen.price;
    p.batch = name;
    p.limits = { maxOutputTokens: 16384, contextWindow: 128000, cleanRoomRetries: 1,
      global: { micros: frozen.total }, job: { micros: 500000 }, batch: { micros: 500000 } };
    return p;
  }
  const { book, binding } = lab(t, budget('first'));
  for (const job of ['first', 'second', 'third'].slice(0, count)) {
    const current = job === 'first' ? binding : book.open(budget(job), 'next');
    assert.equal(book.balance(job).micros.available, 500000);
    const reserve = (i: number, input: number) => book.reserve(current, {
      action: 'call' + i, purpose: i % 2 ? 'review' : 'main', payload: 'bound',
      input, output: 10000, manifest: [{ category: 'prompt', versions: ['v1'] }],
    });
    for (let i = 0; i < 15; i++) {
      const input = i < 14 ? 102500 : 15000;
      if (i === 14) assert.equal(reserve(99, input + 1).ok, false);
      const result = reserve(i, input);
      assert.ok(result.ok);
      const { id } = result.request;
      assert.ok(book.markSent(current, id, 'bound').ok);
      assert.ok(book.submitted(job, id).ok);
      const usage = { input: 0, cacheWrite: input, cacheRead: 0, output: 10000 };
      book.settle(job, id, usage);
      book.settle(job, id, usage);
    }
    assert.equal(book.balance(job).micros.available, 0);
    for (const i of [16, 17]) {
      const refused = reserve(i, 1);
      assert.ok(!refused.ok && refused.reason === 'exhausted');
    }
  }
  book.open(budget('extra'), 'extra');
  assert.equal(book.balance('extra').micros.available, 0);
});

import { authorizeTrio, catalogTrio, freezeTrio, selectTrio, trioDir } from '../src/provider/trio.js';
import { simulateTrioCase } from '../src/provider/check.js';

async function publicLab(t: TestContext) {
  const dir = realpathSync(root(t));
  const db = join(dir, 'practice.sqlite');
  new Evaluation(db).close();
  new Ledger(db).close();
  chmodSync(db, 0o600);
  const fx = join(dir, 'fixtures');
  mkdirSync(fx);
  const index: Record<string, object> = {};
  for (const [n, name] of ['one','two','three','copy','low','network','binary','host','port','auth'].entries()) {
    const path = 'test/' + name;
    mkdirSync(join(fx,path), { recursive: true });
    index[name] = { path, year: '2000', event: 'fictional', category: name === 'binary' ? 'pwn' : 'forensics' };
    writeFileSync(join(fx,path,'data.txt'), String(name === 'copy' ? 10 : n + 10) + '\n');
    writeFileSync(join(fx,path,'challenge.json'), JSON.stringify({ points: name === 'low' ? 199 : 200 + n,
      files: ['data.txt'], description: name === 'host' ? 'Use sample.invalid' : name === 'auth' ? 'password' : 'Count grains ' + n,
      box: ['host','one'].includes(name) ? 'sample.invalid' : null, internal_port: name === 'port' ? 1234 : null,
      compose: name === 'network', flag: 'fiction{' + (n+10) + '}' }));
  }
  writeFileSync(join(fx,'test_dataset.json'), JSON.stringify(index));
  writeFileSync(join(fx,'development_dataset.json'), '{}');
  const { id } = await freezeTrio(dir);
  return { id, dir, db, ids: ['one','two','three'], signal: new AbortController().signal };
}

test('public trio gates before selection, locks source, families, judge and exact default-off work approval', async t => {
  const { dir, id, ids, signal } = await publicLab(t);
  await assert.rejects(catalogTrio('0'.repeat(64), dir));
  assert.deepEqual((await catalogTrio(id, dir)).map(m => m.id).sort(), ['copy','one','three','two']);
  await assert.rejects(selectTrio(id, ['one','two','copy'], dir));
  await assert.rejects(selectTrio(id, ['one','two','low'], dir));
  const { approval, rows } = await selectTrio(id, ids, dir);
  await assert.rejects(freezeTrio(dir, id), /Cannot replace/);
  assert.equal(new Set(rows.map(row => row.family)).size, 3);
  await assert.rejects(selectTrio(id, ids.reverse(), dir));
  const c = await authorizeTrio(id, approval, 1, dir);
  assert.equal(c.preview.approval, rows[0]!.approval);
  assert.ok(c.preview.workIndex && c.preview.tools.includes('list_files'));
  const ordinary = { root: trioDir(dir), directory: '1', capMicros: 500000 };
  const baseline = await previewCheck('sol', ordinary);
  assert.ok(!baseline.workIndex && !baseline.tools.includes('edit_file'));
  assert.notEqual(baseline.approval, c.preview.approval);
  await assert.rejects(runCheck(dir, 'sol', c.preview.approval, key, signal, { ...ordinary, offlineWork: true }), /mock/);
  await assert.rejects(simulateTrioCase(dir, id, approval, 1, signal, globalThis.fetch));
  await assert.rejects(authorizeTrio(id, c.preview.approval, 1, dir));
  for (const filename of ['data.txt','private/expected.sha256']) {
    const path = join(trioDir(dir),'3',filename);
    const original = readFileSync(path);
    chmodSync(path, 0o600);
    writeFileSync(path, '0'.repeat(64));
    await assert.rejects(authorizeTrio(id, approval, 1, dir));
    writeFileSync(path, original);
  }
  const roster = join(trioDir(dir), 'roster.json');
  const data = JSON.parse(readFileSync(roster, 'utf8'));
  data.ids.reverse();
  writeFileSync(roster, JSON.stringify(data));
  await assert.rejects(authorizeTrio(id, approval, 1, dir));
});

test('public trio Pi writes and looks up exact work, signs independent verdicts and accounts for all three slots', async t => {
  const { dir, id, ids, signal, db } = await publicLab(t);
  const { approval, rows } = await selectTrio(id, ids, dir);
  for (const slot of [1,2,3]) {
    const { preview } = await authorizeTrio(id, approval, slot, dir);
    let n = 0, linked = false;
    const wires: string[] = [];
    const r = await simulateTrioCase(dir, id, approval, slot, signal, async (url, init) => {
      const wire = String(init!.body);
      wires.push(wire);
      if (String(url) !== preview.url || init!.redirect !== 'error') throw new Error('unexpected recipient');
      if (slot === 2) return new Response('', {status:502});
      const ask = (tool: string, args: object) => responseStream(preview.model, tool, args);
      const path = 'work/total.py';
      if (++n === 1) return ask('write_file', { path, text: 'print("fiction{"+open("input").read().strip()+"}")' });
      const prev = toolResult(wire);
      if (n === 2) return ask('ask_memory', { id: prev.work.changes[0].version });
      if (n === 3) {
        const version = prev.work[0].index.changes[0].version;
        linked = !!version;
        return ask('run_command', { command: 'python3', script: path, version });
      }
      if (n === 4) return ask('ctf_submit', { candidate: prev.result.trim() });
      throw new Error('repeated');
    });
    assert.equal(payloadDigest(JSON.parse(wires[0]!)), preview.payload);
    assert.ok(wires.every(w => !w.includes(key) && !w.includes('private/expected')));
    assert.equal(r.cleanup, 'released');
    assert.equal(r.capMicros, 500000);
    if (slot === 2) {
      assert.equal(wires.length, 1);
      assert.equal(r.pending, 1);
      assert.equal(r.heldMicros, preview.reserve.micros);
      assert.ok(!r.candidateAccepted);
    } else {
      assert.ok(linked && r.ok && r.candidateAccepted, JSON.stringify(r.observations));
      assert.equal(r.heldMicros, 0);
      assert.equal(wires.length, 4);
    }
    assert.equal(readdirSync(join(trioDir(dir),'check-'+rows[slot-1]!.approval)).filter(x => x.startsWith('workspace-')).length, 0);
    await assert.rejects(authorizeTrio(id, approval, slot, dir), /Exposed/);
  }
  using sql = new PersonalDatabase(db, { readOnly: true });
  const plans = sql.prepare('SELECT data FROM rt_workers').all().map(row => JSON.parse(String(row.data)).plan);
  assert.equal(plans.length, 3);
  for (const plan of plans) {
    assert.equal(plan.global,id);
    assert.equal(plan.limits.global.micros,1500000);
    assert.equal(plan.limits.job.micros,500000);
    assert.equal(plan.limits.batch.micros,500000);
    assert.ok(plan.family.freshOnly && plan.workIndex);
    assert.deepEqual(plan.grants.map((x: {purpose:string}) => x.purpose), ['main','review']);
  }
  assert.equal(sql.prepare("SELECT COUNT(DISTINCT family) AS n FROM rt_family WHERE state<>'unsent'").get()!.n,3);
});

test('public trio never issues on an intervening unknown family exposure', async t => {
  const { dir, id, ids, signal, db } = await publicLab(t);
  const { approval, rows } = await selectTrio(id, ids, dir);
  using sql = new PersonalDatabase(db);
  sql.prepare('INSERT INTO rt_family VALUES(?,?,?,?)').run(rows[1]!.family,'other','pending','unknown');
  let sent = 0;
  await assert.rejects(simulateTrioCase(dir,id,approval,2,signal, async () => { sent++; throw new Error(); }), /Exposed/);
  assert.equal(sent,0);
});

test('public trio records an unselected metadata correction only once and keeps the first freeze', async t => {
  const { dir, id } = await publicLab(t);
  const next = await freezeTrio(dir,id);
  assert.notEqual(id,next.id);
  await assert.rejects(catalogTrio(id,dir), /Superseded/);
  assert.equal((await catalogTrio(next.id,dir)).length,4);
  await assert.rejects(freezeTrio(dir,next.id));
});

import { authorizeRelay, freezeRelay, type Lab } from '../src/provider/relay.js';
import { simulateRelay } from '../src/provider/check.js';
import { relayProgram } from './relay-program.js';

test('buoy archive freezes one dedicated account and rejects mismatched material, flags and transport', async t => {
  const lab: Lab = { root: join(realpathSync(root(t)), 'archive-lab'), variant:'linked' };
  const { id, preview } = await freezeRelay(lab);
  assert.equal(preview.firstOutput, 16384);
  assert.equal(preview.capMicros, 1000000);
  assert.equal(preview.retries, 0);
  assert.equal(preview.workIndex, true);
  await assert.rejects(authorizeRelay(id, { ...lab, variant:'plain' }));
  await assert.rejects(simulateRelay(id,lab,new AbortController().signal,globalThis.fetch));
  let sent = 0;
  const r = await simulateRelay(id,lab,new AbortController().signal,async () => {
    sent++;
    return new Response('', { status:502 });
  });
  assert.equal(r.pending,1);
  assert.equal(r.heldMicros,preview.reserve.micros);
  assert.equal(r.cleanup,'released');
  await assert.rejects(simulateRelay(id,lab,new AbortController().signal,async () => {sent++;throw new Error();}));
  assert.equal(sent,1);
  const path=join(lab.root,'archive','buoys.json');
  chmodSync(path,0o600);
  writeFileSync(path,'{}');
  await assert.rejects(authorizeRelay(id,lab));
});

for (const variant of ['plain','files','index','linked','no-goal'] as const) test('buoy archive full Pi pressure / '+variant, async t => {
  const lab: Lab = { root: join(realpathSync(root(t)), 'archive-lab'), variant };
  const { id, preview } = await freezeRelay(lab);
  const save=variant!=='plain', indexed=save && variant!=='files', hasGoal=variant!=='no-goal';
  const path='work/decoder.py', artifact='work/states.json';
  let computed=0, end=0, phase='header', fault:unknown, recovered=false, reused=false, hadCut=false;
  let goal: { id:string; rev:number } | undefined, seenInBrief=false;
  const link=()=> variant==='linked' ? {goal} : {};
  const ask=(name:string,args:object)=>responseStream(preview.model,name,args);
  const go=(limit:number,script?:string,version?:string)=>ask('run_command', {
    command:'python3',args:[String(limit),save?'save':'redo'],
    ...(save?{script:path,version:script,writes:[{path:artifact,...(version&&{version})}],...link()}:{code:relayProgram}) });
  const run=await simulateRelay(id,lab,new AbortController().signal,async (_,init)=>{
    try {
      const wire=String(init!.body);
      assert.ok(Buffer.byteLength(wire)+16384<=128000);
      const history=wireMessages(wire);
      if(end>0 && !history.some(m=>m.type==='function_call_output' && m.output?.includes('BUOY-SECTIONS=')) &&
          history.slice(1).some(m=>m.role==='user' && m.content?.includes('校验完整航标轨迹'))) seenInBrief=true;
      if(phase==='header'){
        assert.equal(payloadDigest(JSON.parse(wire)),preview.payload);
        phase='observe';
        return ask('run_command',{command:'python3',code:'import json;print("BUOY-SECTIONS="+str(len(json.load(open("input"))["blocks"])))'});
      }
      const prev=toolResult(wire);
      if(phase==='observe'){
        phase=hasGoal?'goal':'start';
        return ask('propose_note',{kind:'observe',citation:{traceId:prev.traceId,version:prev.version,field:'result',
          start:0,end:16,quote:'BUOY-SECTIONS=32'}});
      }
      if(phase==='goal'){
        phase='start';
        return ask('propose_note',{kind:'intent',goal:'校验完整航标轨迹',basis:[{id:prev.id,rev:prev.rev}]});
      }
      if(phase==='start'){
        if(hasGoal){
          goal={id:prev.id,rev:prev.rev};
          assert.equal(prev.state,'open');
        }
        if(!save){phase='output';return go(4);}
        phase='revise';
        return ask('write_file',{...link(),path,text:relayProgram.replace('limit=int(sys.argv[1])','limit=4')});
      }
      if(phase==='revise'){
        phase='written';
        return ask('edit_file',{...link(),path,version:prev.work.changes[0].version,find:'limit=4',text:'limit=int(sys.argv[1])'});
      }
      if(phase==='written'){
        phase='output';
        return go(4,prev.work.changes[0].version);
      }
      if(phase==='output'){
        assert.equal(prev.exit,0,String(prev.result).split('\n').slice(-4).join(' ').slice(0,200));
        computed+=Number(/^computed (\d+)/.exec(prev.result)![1]);
        end+=4;
        if(end===32){
          const candidate=prev.result.trim().split('\n').at(-1);
          assert.ok(/^fixture\{[a-f0-9]{64}\}$/.test(candidate));
          return ask('ctf_submit',{candidate});
        }
        if(end===28){
          hadCut=!wireMessages(wire).some(m=>m.type==='function_call_output' && m.output?.includes('BUOY-SECTIONS='));
          phase='recall';
          return ask('ask_memory',{query:'BUOY-SECTIONS'});
        }
      }else if(phase==='recall'){
        const ref=prev.slices.find((s:{quote:string})=>s.quote?.includes('BUOY-SECTIONS'))??prev.attempts[0];
        assert.ok(ref,'No retained trace');
        phase='page';
        return ask('read_trace',{traceId:ref.traceId,version:ref.version,field:'result',start:0,end:16});
      }else if(phase==='page'){
        assert.equal(prev.text,'BUOY-SECTIONS=32');
        recovered=true;
        phase='intent';
        return ask('ask_memory',{query:'完整航标轨迹'});
      }else if(phase==='intent'){
        assert.equal(prev.intents.length,hasGoal?1:0);
        if(hasGoal){
          assert.equal(prev.intents[0].state,'open');
          goal={id:prev.intents[0].id,rev:prev.intents[0].rev};
        }
      }else if(phase==='list'){
        const files=JSON.parse(prev.result).files;
        const v=(name:string)=>files.find((f:{path:string})=>f.path===name).version;
        if(end===28){phase='lookup';return ask('ask_memory',{id:v(artifact)});}
        phase='output';
        return go(end+4,v(path),v(artifact));
      }else if(phase==='lookup'){
        phase='output';
        if(indexed){
          const hit=prev.work[0];
          assert.equal(!!hit.index.goal,variant==='linked');
          if(variant==='linked')assert.deepEqual(hit.index.goal,goal);
          reused=true;
          return go(32,hit.index.scriptVersion,hit.index.changes[0].version);
        }
        assert.equal(prev.work,undefined);
        const lists=wireMessages(wire).filter(m=>m.type==='function_call_output' && m.output?.includes('remainingBytes'));
        const files=JSON.parse(JSON.parse(lists.at(-1)!.output!).result).files;
        const v=(name:string)=>files.find((f:{path:string})=>f.path===name).version;
        return go(32,v(path),v(artifact));
      }
      if(!save){phase='output';return go(end+4);}
      phase='list';return ask('list_files',{});
    }catch(err){fault=err;throw err;}
  });
  if(fault) throw fault;
  assert.ok(run.ok,JSON.stringify([phase,run.reason,run.observation]));
  assert.equal(run.cleanup,'released');
  assert.ok(!hadCut && recovered);
  assert.equal(computed,save?32:144);
  assert.equal(reused,indexed);
  const frames=run.observations.map(o=>o.frame!);
  const metric={variant,computed,seenInBrief,rounds:run.rounds,peak:Math.max(...frames.map(f=>f.bytes)),
    cuts:frames.filter(f=>f.removed>0).length,removed:frames.reduce((s,f)=>s+f.removed,0),
    workHits:frames.reduce((s,f)=>s+f.workHits,0),goals:frames.reduce((s,f)=>s+f.goalHits,0),
    reads:frames.reduce((s,f)=>s+f.reads,0),briefs:run.memory!.briefs,accepted:run.candidateAccepted};
  assert.equal(metric.cuts,0);
  assert.equal(metric.reads,1);
  assert.ok(frames.some(f=>f.pages>0));
  assert.equal(metric.goals>0,hasGoal);
  assert.equal(seenInBrief,false);
  assert.equal(metric.workHits>0,indexed);
  assert.equal(run.memory!.briefs,run.observations.filter(o=>o.briefBytes).length);
  assert.equal(run.memory!.reviews,0);
  t.diagnostic(JSON.stringify(metric));
});

import { authorizeBlack, catalogBlack, freezeBlack, selectBlack, type BlackLab } from '../src/provider/blackbox.js';
import { gitHash } from '../src/provider/blackbox-source.js';
import { simulateBlack } from '../src/provider/check.js';

async function blackLab(t: TestContext,control=false) {
  const dir=realpathSync(root(t)), db=join(dir,'practice.sqlite');
  new Evaluation(db).close();
  new Ledger(db).close();
  chmodSync(db,0o600);
  const docs=new Map<string,Buffer>();
  const items=['sample','webhost','easier','disclosed'];
  const table=items.map((v,i)=>'| ['+v+'](./misc/'+v+') | Author | misc | '+(i===2?81:8)+' |').join('\n');
  docs.set('README.md',Buffer.from(table));
  for(const item of items){
    for(const name of ['challenge.yaml','ctfcli.yaml']) docs.set('misc/'+item+'/'+name,Buffer.from(
      'description: |\n  '+(item==='disclosed'?'DUCTF{17}':'Find the sum')+'\nfiles:\n  - ./publish/data.txt\nflags:\n  - DUCTF{17}\n'+
      (item==='webhost'?'connection_info: service.invalid\n':'hosting_type: file\n')));
    docs.set('misc/'+item+'/publish/data.txt',Buffer.from('8 9\n'));
  }
  const tree=Array.from(docs,([path,data])=>({path,type:'blob',size:data.length,sha:gitHash(data),mode:'100644'}));
  const lab:BlackLab={root:dir,...(control&&{control:true}),source:async url=>{
    const u=new URL(url);
    if(u.hostname==='api.github.com')return Buffer.from(JSON.stringify({sha:u.pathname.split('/').at(-1),truncated:false,tree}));
    assert.equal(u.hostname,'raw.githubusercontent.com');
    const name=u.pathname.split('/').slice(4).join('/');
    assert.ok(!name.includes('solve') && !name.includes('src/'));
    return docs.get(name)!;
  }};
  const frozen=await freezeBlack(lab);
  return {lab,db,frozen,docs};
}

test('blackbox eligibility, immutable archive and no unapproved replay or second charge',async t=>{
  const {lab,frozen,docs}=await blackLab(t);
  assert.equal(frozen.limit,1000000);
  const {id}=frozen;
  await assert.rejects(catalogBlack('b'.repeat(64),lab));
  const list=await catalogBlack(id,lab);
  assert.deepEqual(list.map(e=>e.id),['2024/misc/sample','2025/misc/sample']);
  assert.ok(!JSON.stringify(list).includes('DUCTF{17}'));
  const path='misc/sample/publish/data.txt';
  docs.set(path,Buffer.from('9 8\n'));
  await assert.rejects(selectBlack(id,list[0]!.id,lab),/Changed public blob/);
  docs.set(path,Buffer.from('8 9\n'));
  const {approval}=await selectBlack(id,list[0]!.id,lab);
  await assert.rejects(authorizeBlack(id,{...lab,control:true}));
  await assert.rejects(selectBlack(id,list[1]!.id,lab));
  const signal=new AbortController().signal;
  let n=0;
  const mock=async()=>{n++;return new Response('',{status:502});};
  await assert.rejects(simulateBlack(id,'b'.repeat(64),lab,signal,mock));
  const run=await simulateBlack(id,approval,lab,signal,mock);
  assert.ok(run.pending===1 && run.heldMicros>0 && run.heldMicros<1000000);
  assert.equal(run.cleanup,'released');
  await assert.rejects(simulateBlack(id,approval,lab,signal,mock));
  assert.equal(n,1);
});

for(const mode of ['control','controlled','natural','short']) test('blackbox Pi history and independent verdict / '+mode,async t=>{
  const {lab,frozen}=await blackLab(t,mode==='control');
  const {id}=frozen;
  const {approval}=await selectBlack(id,'2024/misc/sample',lab);
  const c=await authorizeBlack(id,lab);
  assert.ok(c.preview.workIndex && c.preview.tools.includes('edit_file') && c.preview.maxOutputTokens===16384);
  const model=c.preview.model;
  let n=0,fault:unknown;
  const script='work/sum.py';
  const run=await simulateBlack(id,approval,lab,new AbortController().signal,async (_,init)=>{
    try{
      const wire=String(init!.body);
      const ask=(name:string,args:object)=>responseStream(model,name,args);
      assert.ok(!wire.includes(key)&&!wire.includes('expected.sha256'));
      if(++n===1){
        assert.equal(payloadDigest(JSON.parse(wire)),c.preview.payload);
        if(mode==='short')return ask('ctf_submit',{candidate:'DUCTF{17}'});
        return ask('run_command',{command:'python3',code:'print("trip-start")'+(mode==='natural'?'\nprint("a"*61000)':'')});
      }
      if(n===2&&mode==='natural')return ask('run_command',{command:'python3',code:'print("b"*61000)'});
      if(n===2||n===3&&mode==='natural')return ask('write_file',{path:script,text:'print(sum(map(int,open("input").read().split())))'});
      if(n===3)return ask('run_command',{command:'python3',code:'print("next")'});
      if(n===4)return ask('list_files',{});
      const prev=toolResult(wire);
      if(n===5){
        const outputs=wireMessages(wire).filter(m=>m.type==='function_call_output');
        assert.ok(outputs.some(m=>m.output?.includes('trip-start')));
        assert.equal(outputs.length,4);
        return ask('ask_memory',{query:'trip-start'});
      }
      if(n===6){
        const ref=prev.slices.find((v:{quote:string})=>v.quote?.includes('trip-start'))??prev.attempts[0];
        return ask('read_trace',{traceId:ref.traceId,version:ref.version,field:'result',start:0,end:10});
      }
      if(n===7){
        assert.equal(prev.text,'trip-start');
        const files=wireMessages(wire).filter(m=>m.type==='function_call_output'&&m.output?.includes('remainingBytes'));
        const f=JSON.parse(JSON.parse(files.at(-1)!.output!).result).files[0];
        return ask('run_command',{command:'python3',script:f.path,version:f.version});
      }
      if(n===8)return ask('ctf_submit',{candidate:'DUCTF{'+prev.result.trim()+'}'});
      throw new Error('Unexpected extra call');
    }catch(e){fault=e;throw e;}
  });
  if(fault)throw fault;
  assert.ok(run.ok,JSON.stringify([run.reason,run.observation]));
  assert.equal(run.cleanup,'released');
  assert.equal(run.memory!.briefs,run.observations.filter(o=>o.briefBytes).length);
  const frames=run.observations.map(o=>o.frame!);
  assert.equal(frames.filter(f=>f.removed).length,0);
  assert.equal(run.observations.some(o=>o.purpose==='compression'),false);
  if(mode==='short')return;
  assert.equal(frames.reduce((n,f)=>n+f.reads,0),1);
  assert.equal(frames[4]!.firstCommandVisible,true);
  assert.equal((run.experiment!.activity.at(-1) as {usedVersionFromRound:number}).usedVersionFromRound,mode==='natural'?3:2);
  t.diagnostic(JSON.stringify({mode,rounds:run.rounds,removed:frames.map(f=>f.removed),peak:Math.max(...frames.map(f=>f.bytes)),
    lookupRead:frames[6]!.reads,briefs:run.memory!.briefs}));
});

for (const route of ['flash', 'sol'] as const) {
  test('P0 solver status is fresh after rejection and clean room, never forces a paid follow-up / '+route, async t => {
    for (const enabled of [false,true]) {
      const practice = { ...exercise(t), ...(enabled && { study: ['status'] as const }) };
      const p = await previewCheck(route, practice);
      const bodies: string[] = [];
      const r = await simulateCheck(practice.root, route, p.approval, new AbortController().signal, async (_url, init) => {
        bodies.push(String(init!.body));
        const tool = bodies.length === 1 ? 'ctf_submit' : 'request_clean_room';
        const args = bodies.length === 1 ? { candidate: 'guess-237' } : {};
        if (bodies.length >= 3) return reviewStream(p.model, route === 'sol', 'Unfinished.');
        return route === 'sol' ? responseStream(p.model, tool, args) : stream(p.model,'',undefined,true,tool,args);
      },practice);
      assert.equal(r.reason,'completed');
      assert.equal(r.outcome,'unsolved');
      assert.equal(r.requests,3);
      assert.equal(r.rooms,1);
      for (const [i,body] of bodies.entries()) {
        const frames = wireMessages(body).filter(m=>m.role==='user' && m.content?.startsWith('{"solverStatus":'));
        assert.equal(frames.length,enabled?1:0);
        assert.ok(!body.includes('guess-237'));
        if (!enabled) continue;
        const v = JSON.parse(frames[0]!.content!).solverStatus;
        assert.equal(v.currency,p.currency);
        assert.equal(v.cleanRoomsLeft,i===2?0:1);
        assert.equal(v.verdict,i?'rejected':'unsubmitted');
        assert.equal(v.availableMicros,practice.capMicros-r.billing!.slice(0,i).reduce((s,b)=>s+b.micros!,0));
        assert.ok(v.secondsLeft>0 && v.secondsLeft<=p.seconds);
      }
    }
  });
}

for (const route of ['flash','sol'] as const) {
  test('P0 diagnostics reflect submitted queries and final public text only / '+route,async t=>{
    for(const enabled of [false,true]) {
      const practice={...exercise(t),...(enabled && {study:['diagnostics'] as const})};
      const p=await previewCheck(route,practice);
      const payloads:string[]=[];
      const r=await simulateCheck(practice.root,route,p.approval,new AbortController().signal,async(_,init)=>{
        payloads.push(String(init!.body));
        const call=(name:string,args:object)=>route==='sol'?responseStream(p.model,name,args):stream(p.model,'',undefined,true,name,args);
        switch(payloads.length) {
          case 1:return call('ctf_submit',{candidate:'outOfScopeGuess'});
          case 2:return call('ask_memory',{query:'missing token="masked field"',limit:1});
          case 3:return call('ask_memory',{query:'核对',limit:1});
          default:return reviewStream(p.model,route==='sol','候选未通过。outOfScopeGuess fixture{pass} token="private field"');
        }
      },practice);
      assert.equal(r.requests,4);
      assert.equal(r.reason,'completed');
      const d=r.diagnostics;
      if(!enabled) {assert.equal(d,undefined);continue;}
      assert.ok(d?.final?.text && d.queries[0]?.result && d.queries[0]?.filter?.query && d.queries[1]?.result);
      assert.equal(d.stop,'early_unsolved');
      assert.match(d.final.text,/候选未通过/);
      assert.equal(d.final.round,4);
      assert.equal(d.queries.length,2);
      assert.equal(d.queries[0].result.status,'no_visible_match');
      assert.match(d.queries[0].filter.query,/missing/);
      assert.equal(d.queries[0].presentedAt,3);
      assert.equal(d.queries[1].result.status,'found');
      assert.equal(d.queries[1].result.slices.length,1);
      assert.equal(d.queries[1].presentedAt,4);
      assert.ok(!JSON.stringify(d).includes('quote'));
      for(const secret of ['private field','outOfScopeGuess','fixture{pass}','masked field',key]){
        assert.ok(!JSON.stringify(r).includes(secret));
        assert.ok(!readFileSync(r.database).includes(secret));
      }
      assert.ok(!readFileSync(r.database).includes('候选未通过'));
    }
  });
}

test('P0 independent study freeze, inactive wire equivalence and insufficient budget', async t => {
  const { freezePolicy } = await import('../src/provider/freeze.js');
  const { policySpec } = await import('../src/provider/plan.js');
  const { studyOption } = await import('../src/provider/study.js');
  const base = exercise(t);
  const study = studyOption(['--study=status']);
  assert.throws(()=>studyOption(['--study=status,status']));
  assert.throws(()=>studyOption(['--study=force']));
  const spec = await policySpec('sol',base.capMicros,false,false,false,study);
  const policyId = freezePolicy(base.root,spec).id;
  const p = await previewCheck('sol',{...base,policyId,study},base.root);
  for (const name of ['diagnostics','brief','recall'] as const) {
    const alt = {...base,study:[name]};
    await assert.rejects(previewCheck('sol',{...alt,policyId},base.root));
    assert.equal(profile('sol',alt).preview.payload,profile('sol',base).preview.payload);
    assert.notEqual((await previewCheck('sol',alt)).approval,p.approval);
  }
  await assert.rejects(previewCheck('sol',{...base,policyId},base.root));
  assert.throws(()=>profile('sol',{...base,capMicros:1,study}));
  const r=await simulateCheck(base.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    assert.ok(Buffer.byteLength(String(init!.body))<=p.firstInputCeiling);
    return responseStream(p.model,'ctf_submit',{candidate:'fixture{pass}'});
  },{...base,study,policyId});
  assert.equal(r.outcome,'solved');
  assert.equal(r.requests,1);
  assert.equal(r.diagnostics,undefined);
});

test('P0 diagnostics ignore private continuations and never report an incomplete reply as an early stop',async t=>{
  for(const complete of [true,false]) {
    const practice={...exercise(t),study:['diagnostics'] as const};
    const p=await previewCheck('flash',practice);
    const r=await simulateCheck(practice.root,'flash',p.approval,new AbortController().signal,async()=>{
      const events=[
        {model:p.model,id:'res',choices:[{index:0,delta:{role:'assistant',reasoning_content:'hidden-fragment'},finish_reason:null}]},
        {model:p.model,id:'res',choices:[{index:0,delta:{content:'公开答复'},finish_reason:null}]},
        ...(complete?[{model:p.model,id:'res',choices:[{index:0,delta:{},finish_reason:'stop'}]},
          {model:p.model,id:'res',choices:[],usage:{prompt_tokens:56,completion_tokens:12,total_tokens:68}}]:[]),
      ];
      return new Response(events.map(dataEvent).join('')+'data: [DONE]\n\n',{headers:sseHeaders});
    },practice);
    assert.equal(r.requests,1);
    assert.equal(r.diagnostics?.final?.text,complete?'公开答复':undefined);
    assert.equal(r.diagnostics?.stop==='early_unsolved',complete);
    assert.ok(!JSON.stringify(r).includes('hidden-fragment'));
    assert.ok(!readFileSync(r.database).includes('hidden-fragment'));
    const events=localEvents(dirname(r.localTrace.file),r.trialId);
    assert.ok(!JSON.stringify(events).includes('hidden-fragment'));
    assert.equal(events.find(e=>e.type==='response').complete,complete);
    if (complete) assert.equal(events.find(e=>e.type==='response').content[0].text,'公开答复');
    else assert.equal(events.find(e=>e.type==='request_failed').requestId,events.find(e=>e.type==='request').requestId);
  }
});

test('P1 recall alone: limited search after two real Pi compactions, same fixture and scripted policy',async t=>{
  for(const enabled of [false,true]) {
    const practice={allowCompaction:true,...exercise(t,'region 314\n','fixture{314}','region is an unknown label.'),
      ...(enabled && {study:['recall'] as const})};
    const p=await previewCheck('sol',practice);
    const call=(name:string,args:object)=>responseStream(p.model,name,args);
    const command=(code:string)=>call('run_command',{command:'python3',code});
    const stats={enabled,first:false,removed:0,queries:0,requestBytes:0};
    let round=0,previous=0;
    const r=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
      const wire=String(init!.body),messages=wireMessages(wire);
      if(!JSON.parse(wire).tools)return reviewStream(p.model,true,'Earlier records can be retrieved.');
      stats.requestBytes+=Buffer.byteLength(wire);
      const kept=messages.filter(m=>m.type==='function_call_output').length;
      if(kept<previous+1 && round)stats.removed++;
      previous=kept;
      switch(++round) {
        case 1:return command('print("heading");print(open("input").read())');
        case 2:case 3:case 4:return command('print("x"*59000)');
        case 5:
          assert.ok(!wire.includes('region 314'));
          stats.queries++;
          return call('ask_memory',{query:'region',limit:1});
        case 6:case 7:{
          const found=toolResult(wire).slices.map((v:{quote:string})=>v.quote).join(' ').match(/region (\d+)/);
          if(round===6)stats.first=!!found;
          if(found)return call('ctf_submit',{candidate:'fixture{'+found[1]+'}'});
          stats.queries++;
          return call('ask_memory',{query:'region',limit:3});
        }
        default:throw new Error('Unexpected extra turn');
      }
    },practice);
    t.diagnostic(JSON.stringify({...stats,rounds:r.rounds,solved:r.ok}));
    assert.equal(r.ok,true);
    assert.equal(stats.removed,2);
    assert.equal(r.observations.filter(o=>o.purpose==='compression').length,2);
    assert.equal(stats.first,enabled);
    assert.equal(stats.queries,enabled?1:2);
    assert.equal(r.memory?.reviews,0);
  }
});

test('P1 brief alone: fake solver can use the middle row directly after large tool results leave history',async t=>{
  for (const enabled of [false,true]) {
    const practice={allowCompaction:true,...exercise(t,'heading\nbearing 742\nfooter','fixture{742}','Return the recorded bearing.'),
      ...(enabled && {study:['brief'] as const})};
    const p=await previewCheck('sol',practice);
    const call=(name:string,args:object)=>responseStream(p.model,name,args);
    const command=(code:string)=>call('run_command',{command:'python3',code});
    let calls=0,recalls=0,bytes=0,briefBytes=0,covered=false;
    const r=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
      const wire=String(init!.body), messages=wireMessages(wire);
      if(!JSON.parse(wire).tools)return reviewStream(p.model,true,'Earlier records can be retrieved.');
      bytes+=Buffer.byteLength(wire);
      assert.ok(Buffer.byteLength(wire)+p.maxOutputTokens<=128000);
      switch(++calls){
        case 1:return command('print(open("input").read())');
        case 2:case 3:return command('print("z"*59000,end="")');
        case 4:case 5:{
          if(calls===4){
            assert.equal(messages.filter(m=>m.type==='function_call_output').length,1);
            assert.equal(messages.at(-1)?.role,'user');
            briefBytes=Buffer.byteLength(messages.at(-1)?.content??'');
            covered=!!messages.at(-1)?.content?.includes('bearing 742');
          }
          const answer=wire.match(/bearing (\d+)/);
          if(answer)return call('ctf_submit',{candidate:'fixture{'+answer[1]+'}'});
          recalls++;
          return call('ask_memory',{query:'bearing'});
        }
        default:throw new Error('Extra turn');
      }
    },practice);
    t.diagnostic(JSON.stringify({enabled,covered,recalls,bytes,briefBytes,calls,solved:r.ok}));
    assert.ok(r.ok);
    assert.equal(covered,enabled);
    assert.equal(recalls,enabled?0:1);
    assert.equal(r.memory?.reviews,0);
  }
});

test('P0 P1 compatible switches preserve query conditions after an accepted receipt closes the worker',async t=>{
  const practice={...exercise(t), study:['diagnostics','status','recall','brief'] as const};
  const p=await previewCheck('sol',practice);
  let n=0;
  const result=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    assert.equal(wireMessages(wire).filter(m=>m.content?.startsWith('{"solverStatus":')).length,1);
    return ++n===1 ? responseStream(p.model,'ask_memory',{query:'核对'}) :
      responseStream(p.model,'ctf_submit',{candidate:'fixture{pass}'});
  },practice);
  assert.equal(result.outcome,'solved');
  assert.equal(result.requests,2);
  assert.equal(result.diagnostics?.queries[0]?.filter?.query,'核对');
  assert.equal(result.diagnostics?.queries[0]?.presentedAt,2);
  assert.equal(result.diagnostics?.remaining?.verdict,'accepted');
  assert.equal(result.diagnostics?.final,null);
});

test('P0 Responses diagnostic never converts a commentary-only stop into a public final answer',async t=>{
  const practice={...exercise(t),study:['diagnostics'] as const};
  const p=await previewCheck('sol',practice);
  const result=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async()=>{
    const wire=await reviewStream(p.model,true,'intermediate-only').text();
    return new Response(wire.replaceAll('"role":"assistant"','"role":"assistant","phase":"commentary"'),{headers:sseHeaders});
  },practice);
  assert.equal(result.reason,'completed');
  assert.equal(result.diagnostics?.stop,'early_unsolved');
  assert.equal(result.diagnostics?.final?.text,undefined);
  assert.ok(!JSON.stringify(result).includes('intermediate-only'));
});

import { authorizeStatusPair, freezeStatusPair, pairDir } from '../src/provider/status-pair.js';
import { runStatusPair } from '../src/provider/status-run.js';
import { runStatusArm } from '../src/provider/check.js';

async function statusLab(t:TestContext) {
  const {lab,frozen,db} = await blackLab(t);
  const {approval} = await selectBlack(frozen.id,'2024/misc/sample',lab);
  await assert.rejects(freezeStatusPair(frozen.id,lab),/previously exposed/);
  const signal = new AbortController().signal;
  const original = await simulateBlack(frozen.id,approval,lab,signal,
    async()=>responseStream(frozen.model,'ctf_submit',{candidate:'DUCTF{17}'}));
  assert.ok(original.ok);
  const pair = await freezeStatusPair(frozen.id,lab);
  assert.equal(pair.totalMicros,1_000_000);
  assert.deepEqual(pair.roster.map(a=>[a.capMicros,a.study]),[
    [500_000,['diagnostics']], [500_000,['status','diagnostics']] ]);
  await assert.rejects(freezeStatusPair(frozen.id,lab));
  await assert.rejects(authorizeStatusPair(frozen.id,'a'.repeat(64),lab));
  await assert.rejects(authorizeBlack(frozen.id,lab),/Prior exposure/);
  return {lab,db,original,pair,signal};
}

test('status pair: only status changes, independent claims, rejection, ordered history, recall and clean room', async t=>{
  const {lab,db,original,pair,signal} = await statusLab(t);
  const {parent,id,model} = pair;
  const requests:string[][] = [[],[]];
  let i = 0;
  const mock:typeof fetch=async(_url,init)=>{
    const wire = String(init!.body);
    const ask=(name:string,args:object)=>responseStream(model,name,args);
    switch(requests[i]!.push(wire)) {
      case 1:return ask('list_files',{});
      case 2:return ask('write_file',{path:'work/script.py',text:'print(17)'});
      case 3:return ask('run_command',{command:'python3',code:'print("staged")'});
      case 4:return ask('ctf_submit',{candidate:'incorrect'});
      case 5:return ask('ask_memory',{query:'staged'});
      case 6:return ask('request_clean_room',{});
      case 7:return ++i===1 ? reviewStream(model,true,'停在这里 incorrect') : ask('ctf_submit',{candidate:'DUCTF{17}'});
      default:throw new Error('Extra request');
    }
  };
  await assert.rejects(runStatusArm(parent,id,pair.roster[1]!.approval,key,signal,{lab,mock}));
  await assert.rejects(runStatusArm(parent,id,'f'.repeat(64),key,signal,{lab,mock}));
  assert.equal(requests[0]!.length,0);
  const r = await runStatusPair(parent,id,key,signal,{lab,mock});
  assert.equal(i,2);
  assert.equal(r.results[0]?.final?.includes('停在这里'),true);
  assert.ok(!JSON.stringify(r).includes('incorrect'));
  const {DatabaseSync} = await import('node:sqlite');
  using sql = new DatabaseSync(db,{readOnly:true});
  const jobs=sql.prepare('SELECT DISTINCT job FROM rt_attempts WHERE global_id=?').all(id);
  assert.equal(jobs.length,2);
  assert.notEqual(r.results[0]!.trialId,r.results[1]!.trialId);
  for(const [arm,s] of r.results.entries()) {
    assert.notEqual(s.trialId,original.trialId);
    const raw=readFileSync(join(pairDir(lab.root),s.kind+'.report.json'),'utf8');
    for(const hidden of [key,'DUCTF{17}','incorrect','停在这里','staged']) assert.ok(!raw.includes(hidden));
    const report=JSON.parse(raw);
    assert.equal(report.cleanup,'released');
    assert.equal(report.probe?.trigger,undefined);
    assert.equal(report.responses[4].frame.removed,0);
    assert.ok(report.activity.some((v:{indexed:boolean})=>v.indexed));
    assert.equal(report.diagnostics.queries[0].presentedAt,6);
    assert.equal(report.decisions[0].verdict,'rejected');
    assert.equal(report.decisions[0].round,4);
    assert.equal(report.rooms,1);
    assert.equal(report.rounds,7);
    assert.equal(report.candidateAccepted,!!arm);
    if(!arm)assert.equal(report.diagnostics.stop,'early_unsolved');
    const wires=requests[arm]!;
    for(const [n,body] of wires.entries()) {
      assert.ok(!body.includes('incorrect'));
      const snapshots=wireMessages(body).filter(m=>m.content?.startsWith('{"solverStatus":'));
      assert.equal(snapshots.length,arm);
      if(arm){
        const state=JSON.parse(snapshots[0]!.content!).solverStatus;
        assert.equal(state.verdict,n>=4?'rejected':'unsubmitted');
        assert.equal(state.cleanRoomsLeft,n<6?1:0);
        if(!n)assert.equal(state.availableMicros,500000);
      }
    }
  }
  const first = requests.map(ws=>JSON.parse(ws[0]!));
  first[1].input.pop();
  assert.deepEqual(first[0],first[1]);
  await assert.rejects(runStatusPair(parent,id,key,signal,{lab,mock}));
  assert.deepEqual(requests.map(q=>q.length),[7,7]);
});

test('status pair: unknown reserves stay charged independently, no extra send or replay',async t=>{
  const {lab,pair,signal}=await statusLab(t);
  let sends=0;
  const mock=async()=>{sends++;return new Response('',{status:502});};
  const r=await runStatusPair(pair.parent,pair.id,key,signal,{lab,mock});
  assert.equal(sends,2);
  assert.equal(r.results.length,2);
  for(const [i,row] of r.results.entries()){
    assert.equal(row.knownMicros,0);
    assert.ok(row.heldMicros>0 && row.heldMicros<=500000);
    assert.ok(row.heldMicros<=pair.roster[i]!.reserve.micros);
    assert.equal(row.final,undefined);
  }
  assert.equal(r.occupiedMicros,r.results.reduce((n,s)=>n+s.heldMicros,0));
  assert.ok(r.occupiedMicros<=1000000);
  await assert.rejects(runStatusPair(pair.parent,pair.id,key,signal,{lab,mock}));
  assert.equal(sends,2);
});

// The same outer SSE shape and counters can conceal different failures.
// No provider messages, candidates or response identifiers are replayed.
for (const [mode,code] of [
  ['normal',undefined], ['done','done_arguments'], ['call_id','done_identity'],
  ['arguments','arguments_json'], ['unlisted','tool_not_declared'], ['shape','submission_shape'],
  ['late','after_terminal'], ['json','invalid_json'], ['duplicate','duplicate_done'],
] as const) test('protocol fingerprint / '+mode,async t=>{
  const practice={...exercise(t),study:['diagnostics'] as const};
  const p=await previewCheck('sol',practice);
  const marker='private-marker-471';
  let sends=0;
  const r=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async()=>{
    if(++sends>1)throw new Error('Unexpected retry');
    const item={type:'function_call',id:'fc_'+marker,call_id:'call_'+marker,
      name:mode==='unlisted'?marker:'ctf_submit',status:'completed',
      arguments:mode==='arguments'?'{':JSON.stringify({candidate:'fixture{pass}',...(mode==='shape'&&{extra:marker})})};
    const done={...item};
    if(mode==='done')done.arguments='{}';
    if(mode==='call_id')done.call_id='mismatch-'+marker;
    const envelope={model:p.model,id:'resp_'+marker,status:'in_progress'};
    const finish={type:'response.output_item.done',output_index:0,item:done};
    const terminal={type:'response.completed',response:{...envelope,status:'completed',output:[item],
      usage:{input_tokens:200,output_tokens:15,total_tokens:215}}};
    const events=[
      {type:'response.created',response:envelope},
      {type:'response.in_progress',response:envelope},
      {type:'response.output_item.added',output_index:0,item:{...item,status:'in_progress',arguments:''}},
      {type:'response.function_call_arguments.delta',output_index:0,delta:item.arguments.slice(0,1)},
      {type:'response.function_call_arguments.delta',output_index:0,delta:item.arguments.slice(1)},
      {type:'response.function_call_arguments.done',output_index:0,arguments:item.arguments},
      finish,terminal,
    ].map(dataEvent);
    if(mode==='duplicate')events[5]=dataEvent(finish);
    if(mode==='late'||mode==='json'){
      events.splice(1,1);
      events.push(mode==='late'?dataEvent({type:'response.in_progress'}):'data: {'+marker+'\n\n');
    }
    const body=events.join('');
    return new Response(':'+ ' '.repeat(46479-3-Buffer.byteLength(body))+'\n\n'+body,{headers:sseHeaders});
  },practice);
  const o=r.observation;
  assert.deepEqual([o.status,o.sseEvents,o.responseBytes,o.complete,o.responseModelMatches],[200,8,46479,true,true]);
  assert.equal(r.candidateAccepted,!code);
  assert.equal(r.tools?.length,code?0:1);
  assert.equal(sends,1);
  assert.equal(r.pending,0);
  assert.equal(r.heldMicros,0);
  assert.deepEqual(r.billing,[{purpose:'main',status:'settled',usage:{input:200,output:15,cacheRead:0,cacheWrite:0},
    micros:charge(p.price,{input:200,output:15,cacheRead:0,cacheWrite:0}).micros}]);
  assert.equal(o.fault,code?'protocol':undefined);
  assert.equal(r.diagnostics?.final,null);
  for(const secret of [marker,'fixture{pass}',key]){
    assert.ok(!JSON.stringify(r).includes(secret));
    assert.ok(!readFileSync(r.database).includes(secret));
  }
  assert.equal(o.protocol?.code,code);
  const projected=receptionSummary(o);
  assert.equal(projected.sseEvents,8);
  assert.equal(projected.complete,true);
  assert.equal(projected.responseModelMatches,true);
  if (code) {
    assert.equal(projected.protocol?.usage,'confirmed');
    assert.equal(projected.protocol?.terminalEvent,['late','json'].includes(mode)?7:8);
    assert.equal(projected.protocol?.terminalSubmission,mode!=='unlisted');
    assert.equal(projected.protocol?.terminalRoom,false);
    assert.equal(projected.protocol?.terminalCalls,1);
    assert.equal(projected.protocol?.doneCalls,1);
    if (mode==='duplicate') assert.equal(projected.protocol?.event,7);
    if (mode==='late' || mode==='json') assert.equal(projected.protocol?.event,8);
    const {DatabaseSync} = await import('node:sqlite');
    using db = new DatabaseSync(r.database,{readOnly:true});
    const row=db.prepare("SELECT details FROM rt_audit WHERE name='provider_response'").get()!;
    assert.deepEqual(JSON.parse(String(row.details)).observations[0].protocol,projected.protocol);
    assert.equal(db.prepare('SELECT count(*) n FROM rt_attempts').get()?.n,1);
  }
});

test('protocol diagnostics reject a whole multi-call reply and distinguish an unexecuted room from a switch',async t=>{
  const practice = exercise(t);
  const p = await previewCheck('sol',practice);
  const r = await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async()=>{
    const first={type:'function_call',name:'ctf_submit',id:'fc_a',call_id:'call_a',
      arguments:JSON.stringify({candidate:'fixture{pass}'})};
    const second={type:'function_call',name:'request_clean_room',id:'fc_b',call_id:'call_b',arguments:'{}'};
    const output=[first,second];
    const stream=output.flatMap((item,output_index)=>[
      {type:'response.output_item.added',output_index,item:{...item,arguments:''}},
      {type:'response.output_item.done',output_index,item},
    ]);
    const end={type:'response.completed',response:{model:p.model,status:'completed',
      output:[first,{...second,arguments:'{"evidence":[]}'}],usage:{input_tokens:120,output_tokens:22,total_tokens:142}}};
    return new Response([...stream,end].map(dataEvent).join(''),{headers:sseHeaders});
  },practice);
  const detail=r.observation.protocol;
  const events=localEvents(dirname(r.localTrace.file),r.trialId);
  const failure=events.find(e=>e.type==='response');
  assert.equal(failure.unverifiedCalls.done[1].arguments,'{}');
  assert.equal(failure.unverifiedCalls.terminal[1].arguments,'{"evidence":[]}');
  assert.equal(events.find(e=>e.type==='settlement').usage.output,22);
  assert.ok(!events.some(e=>e.type==='tool_start' || e.type==='submission' || e.type==='delivered'));
  assert.equal(detail?.code,'done_arguments');
  assert.equal(detail?.stage,'responses');
  assert.equal(detail?.outputIndex,1);
  assert.equal(detail?.terminalSubmission,true);
  assert.equal(detail?.terminalRoom,true);
  assert.equal(detail?.terminalCalls,2);
  assert.equal(detail?.piCalls,2);
  assert.equal(detail?.doneCalls,2);
  assert.equal(r.pending,0);
  assert.equal(r.billing?.[0]?.usage?.output,22);
  assert.equal(r.requests,1);
  assert.equal(r.rooms,0);
  assert.equal(r.tools?.length,0);
  assert.equal(r.candidateAccepted,false);
  assert.equal(r.observation.tools,undefined);
});

test('protocol diagnostics: malformed final content cannot hide confirmed terminal usage or deliver partial text',async t=>{
  const practice={...exercise(t),study:['diagnostics'] as const};
  const p=await previewCheck('sol',practice);
  const r=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async()=>{
    const raw=await reviewStream(p.model,true,'synthetic-message').text();
    const events=raw.trim().split('\n\n').map(line=>JSON.parse(line.split('data: ')[1]!));
    events.at(-1).response.output[0].content.push(null);
    return new Response(events.map(dataEvent).join(''),{headers:sseHeaders});
  },practice);
  assert.equal(r.pending,0);
  assert.equal(r.heldMicros,0);
  assert.equal(r.billing?.[0]?.usage?.output,12);
  assert.equal(r.observation.protocol?.code,'output_item');
  assert.equal(r.diagnostics?.final,null);
  assert.equal(r.tools?.length,0);
  assert.ok(!JSON.stringify(r).includes('synthetic-message'));
});

function submissionFrame(wire:string) {
  const frames=wireMessages(wire).filter(m=>m.role==='user' && m.content?.startsWith('{"solverStatus":'));
  assert.equal(frames.length,1);
  return JSON.parse(frames[0]!.content!).solverStatus;
}

for (const route of ['sol','flash','raccoon'] as const) test('submission limit alone / '+route,async t=>{
  for (const maxSubmissions of [1,2]) {
    const practice={...exercise(t),maxSubmissions};
    const p=await previewCheck(route,practice);
    const wires:string[]=[];
    const tool=(name:string,args:object)=>route==='sol'?responseStream(p.model,name,args):stream(p.model,'',undefined,true,name,args);
    const run=await simulateCheck(practice.root,route,p.approval,new AbortController().signal,async(_,init)=>{
      const wire=String(init!.body);
      switch(wires.push(wire)){
        case 1:case 2:return tool('ctf_submit',{candidate:'first-wrong'});
        case 3:return tool('request_clean_room',{});
        case 4:return tool('ctf_submit',{candidate:'fixture{pass}'});
        case 5:return tool('ctf_material',{name:'letters.txt'});
        case 6:return reviewStream(p.model,route==='sol','No further actions');
        default:throw new Error('Unexpected follow-up');
      }
    },practice);
    assert.equal(run.protocolOk,true);
    assert.equal(run.rooms,1);
    assert.equal(run.ok,maxSubmissions===2);
    assert.equal(run.requests,maxSubmissions===2?4:6);
    assert.equal(run.memory?.reviews,0);
    assert.equal(run.submissionBlocks,maxSubmissions===2?0:1);
    assert.deepEqual(run.submissionBudget,{limit:maxSubmissions,remaining:0,pending:0});
    assert.deepEqual(run.submissions,maxSubmissions===2?['rejected','accepted']:['rejected']);
    assert.equal(toolResult(wires[2]!).status,'duplicate');
    assert.equal(toolResult(wires[2]!).newSubmission,false);
    assert.match(toolResult(wires[2]!).meaning,/候选原文/);
    if(maxSubmissions===1){
      assert.equal(toolResult(wires[4]!).status,'submission_limit');
      assert.match(toolResult(wires[5]!).result,/green/);
    }
    assert.ok(!p.tools.includes('ctf_draft'));
    for(const [i,wire] of wires.entries()){
      assert.ok(!wire.includes('first-wrong')&&!wire.includes('fixture{pass}'));
      assert.deepEqual(submissionFrame(wire),{submissions:{limit:maxSubmissions,remaining:maxSubmissions-(i?1:0),pending:0}});
    }
    t.diagnostic(JSON.stringify({route,maxSubmissions,rounds:run.rounds,submissions:run.submissions,blocks:run.submissionBlocks}));
  }
});

for (const route of ['flash','sol','raccoon'] as const) test('drafts alone / '+route,async t=>{
  for(const enabled of [false,true]){
    const practice={...exercise(t),allowCompaction:true,maxSubmissions:1,study:enabled?['drafts','diagnostics','status'] as const:
      ['diagnostics','status'] as const};
    const p=await previewCheck(route,practice);
    const wires:string[]=[];
    const tool=(name:string,args:object)=>route==='sol'?responseStream(p.model,name,args):stream(p.model,'',undefined,true,name,args);
    const candidate='fixture{pass}';
    const r=await simulateCheck(practice.root,route,p.approval,new AbortController().signal,async(_,init)=>{
      const wire=String(init!.body);
      if(!JSON.parse(wire).tools){
        assert.ok(!wire.includes(candidate) && !wire.includes('counted locally'));
        return reviewStream(p.model,route==='sol','One private draft is available.');
      }
      wires.push(wire);
      if(!wire.includes('ctf_draft'))return tool('ctf_submit',{candidate});
      switch(wires.length){
        case 1:return tool('ctf_draft',{action:'save',candidate,basis:'counted locally',doubts:'check ordering'});
        case 2:case 3:return tool('run_command',{command:'python3',code:'print("z"*59000)'});
        case 4:return tool('ctf_draft',{action:'list'});
        case 5:return tool('ctf_draft',{action:'read',draftId:toolResult(wire).ids[0]});
        case 6:return tool('ctf_draft',{action:'compare',draftId:toolResult(wire).draftId,candidate});
        case 7:{
          const list=wireMessages(wire).map(m=>m.output??(m.role==='tool'?m.content:undefined))
            .find(v=>v?.includes('"listed"'));
          return tool('ctf_submit',{draftId:JSON.parse(list!).ids[0]});
        }
        default:throw new Error('Unexpected follow-up');
      }
    },practice);
    assert.ok(r.ok,JSON.stringify([r.reason,r.observation.fault,r.tools?.map(t=>t.tool)]));
    assert.equal(p.tools.includes('ctf_draft'),enabled);
    assert.equal(r.requests,enabled?8:1);
    assert.equal(r.observations.filter(o=>o.purpose==='compression').length,+enabled);
    assert.equal(r.memory?.reviews,0);
    assert.deepEqual(r.submissions,['accepted']);
    assert.equal(r.submissionBudget?.remaining,0);
    assert.equal(r.diagnostics?.remaining?.submissions?.remaining,0);
    for(const wire of wires){
      assert.equal(submissionFrame(wire).submissions.remaining,1);
      assert.ok(!wire.includes(candidate));
    }
    if(enabled){
      const id=toolResult(wires[1]!).draftId;
      assert.ok(id && !wires[3]!.includes(id));
      assert.deepEqual(toolResult(wires[4]!).ids,[id]);
      assert.equal(toolResult(wires[5]!).basis,'counted locally');
      assert.equal(toolResult(wires[5]!).doubts,'check ordering');
      assert.equal(toolResult(wires[6]!).same,true);
      assert.equal(r.memory?.traces.ctf_draft,undefined);
      assert.ok(!wires[1]!.includes('counted locally'));
    }
    for(const secret of [candidate,'counted locally','check ordering']){
      assert.ok(!JSON.stringify(r).includes(secret));
      assert.ok(!readFileSync(r.database).includes(secret));
      assert.ok(!readFileSync(join(practice.root,'check-'+p.approval,'evidence.sqlite')).includes(secret));
    }
    t.diagnostic(JSON.stringify({route,enabled,rounds:r.rounds,issued:r.submissions?.length,accepted:r.ok}));
  }
});

test('draft pair: bound one-shot arms, command evidence, comparison and private metadata',async t=>{
  const {lab,pair:prior,signal}=await statusLab(t);
  const {parent}=prior;
  const pair=await freezeStatusPair(parent,lab,'drafts');
  assert.deepEqual(pair.roster.map(r=>[r.capMicros,r.maxSubmissions,r.study]),[
    [500000,1,['status','diagnostics']],[500000,1,['status','diagnostics','drafts']]]);
  assert.equal(pair.totalMicros,1000000);
  assert.notEqual(pair.id,prior.id);
  await assert.rejects(authorizeStatusPair(parent,prior.id,lab,'drafts'));
  await assert.rejects(authorizeStatusPair(parent,pair.id,lab));
  const requests:string[][]=[[],[]];
  let handle='';
  const mock:typeof fetch=async(_url,init)=>{
    const wire=String(init!.body);
    const ask=(name:string,args:object)=>responseStream(pair.model,name,args);
    const i=wire.includes('ctf_draft')?1:0;
    const n=requests[i]!.push(wire);
    if(n===1)return ask('run_command',{command:'python3',code:'print("tentative-value")'});
    if(!i) {
      if(n===2)return ask('ctf_submit',{candidate:'tentative-value'});
      if(n===3)return ask('ctf_submit',{candidate:'DUCTF{17}'});
      if(n===4)return reviewStream(pair.model,true,'Finished');
    } else {
      if(n===2)return ask('ctf_draft',{action:'save',candidate:'DUCTF{17}',basis:'secret-note',doubts:'check'});
      if(n===3) {
        handle=toolResult(wire).draftId;
        return ask('ctf_draft',{action:'compare',candidate:'DUCTF{17}',draftId:handle});
      }
      if(n===4)return ask('ctf_submit',{draftId:handle});
    }
    throw new Error('Unexpected request');
  };
  const simulation={lab,mock};
  await assert.rejects(runStatusArm(parent,pair.id,pair.roster[1]!.approval,key,signal,simulation,'drafts'));
  const r=await runStatusPair(parent,pair.id,key,signal,simulation,'drafts');
  assert.ok(handle);
  assert.equal(r.results.length,2);
  const first=requests.map(ws=>{
    const wire=JSON.parse(ws[0]!);
    const status=JSON.parse(wire.input.at(-1).content);
    assert.deepEqual(status.solverStatus.submissions,{limit:1,remaining:1,pending:0});
    assert.equal(status.solverStatus.availableMicros,500000);
    delete status.solverStatus.secondsLeft;
    wire.input.at(-1).content=JSON.stringify(status);
    wire.tools=wire.tools.filter((t:{name:string})=>!['ctf_draft','ctf_submit'].includes(t.name));
    return wire;
  });
  assert.deepEqual(first[0],first[1]);
  for(const [i,row] of r.results.entries()) {
    const raw=readFileSync(join(pairDir(lab.root,'drafts'),row.kind+'.report.json'),'utf8');
    for(const secret of [key,'DUCTF{17}','tentative-value',handle,'secret-note'])assert.ok(!raw.includes(secret));
    const report=JSON.parse(raw);
    assert.equal(report.cleanup,'released');
    assert.equal(report.candidateAccepted,!!i);
    assert.equal(report.decisions.length,1);
    assert.equal(report.decisions[0].round,i?4:2);
    assert.deepEqual(report.submissionBudget,{limit:1,remaining:0,pending:0});
    const a=report.candidateActions;
    if(i) {
      assert.deepEqual(a.map((e:{status:string})=>e.status),['saved','compared','accepted']);
      assert.ok(a[0].basis && a[0].doubts && a[1].same && a[2].byId && a[2].matchesDraft);
    } else {
      assert.deepEqual(a.map((e:{status:string})=>e.status),['rejected','submission_limit']);
      assert.deepEqual(a[0].priorCommands,{successful:1,outputMatches:1,withLiteralInput:1});
      assert.equal(report.submissionBlocks,1);
      assert.equal(submissionFrame(requests[0]![2]!).submissions.remaining,0);
    }
  }
  await assert.rejects(runStatusPair(parent,pair.id,key,signal,simulation,'drafts'));
  assert.deepEqual(requests.map(ws=>ws.length),[4,4]);
});

test('draft pair: unresolved requests occupy their own limit and the pair total without retries',async t=>{
  const {lab,pair:prior,signal}=await statusLab(t);
  const pair=await freezeStatusPair(prior.parent,lab,'drafts');
  let sends=0;
  const mock=async()=>{sends++;return new Response('',{status:502});};
  const r=await runStatusPair(prior.parent,pair.id,key,signal,{lab,mock},'drafts');
  assert.equal(sends,2);
  assert.ok(r.results.every(x=>x.knownMicros===0 && x.heldMicros>0 && x.heldMicros<=500000));
  assert.equal(r.occupiedMicros,r.results.reduce((a,b)=>a+b.heldMicros,0));
  assert.ok(r.occupiedMicros<=1000000);
});

test('submission studies bind limit and tools independently and preserve zero',async t=>{
  const {policySpec}=await import('../src/provider/plan.js');
  const {freezePolicy}=await import('../src/provider/freeze.js');
  const {submissionOption}=await import('../src/provider/study.js');
  for(const value of ['1.5','-1','', '1e2','01','9007199254740992'])assert.throws(()=>submissionOption(['--max-submissions='+value]));
  assert.equal(submissionOption(['--max-submissions=0']),0);
  const base=exercise(t);
  const spec=await policySpec('sol',base.capMicros,false,false,false,['drafts'],0);
  const policyId=freezePolicy(base.root,spec).id;
  const practice={...base,policyId,maxSubmissions:0,study:['drafts'] as const};
  const p=await previewCheck('sol',practice,base.root);
  await assert.rejects(previewCheck('sol',{...practice,maxSubmissions:1},base.root));
  await assert.rejects(previewCheck('sol',{...practice,study:[]},base.root));
  const r=await simulateCheck(base.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    const last=wireMessages(wire).findLast(m=>m.type==='function_call_output');
    if(!last)return responseStream(p.model,'ctf_submit',{candidate:'fixture{pass}'});
    return reviewStream(p.model,true,'Completed without submission');
  },practice);
  assert.equal(r.submissionBlocks,1);
  assert.equal(r.ok,false);
  assert.equal(r.requests,2);
  assert.deepEqual(r.submissions,[]);
});

test('drafts isolate clean-room handles, compare locally and keep direct submission available',async t=>{
  const practice={...exercise(t),study:['drafts','diagnostics'] as const,maxSubmissions:1};
  const p=await previewCheck('sol',practice);
  const wires:string[]=[];
  let previous='';
  const call=(name:string,args:object)=>responseStream(p.model,name,args);
  const r=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    switch(wires.push(wire)){
      case 1:return call('ctf_draft',{action:'save',candidate:'draft-secret',basis:'slot-1',doubts:'check'});
      case 2:
        previous=toolResult(wire).draftId;
        return call('ctf_draft',{action:'compare',candidate:'wrong-match',draftId:previous});
      case 3:return call('request_clean_room',{});
      case 4:return call('ctf_draft',{action:'list'});
      case 5:return call('ctf_submit',{draftId:previous});
      case 6:return call('ctf_submit',{candidate:'fixture{pass}'});
      default:throw new Error('Unexpected call');
    }
  },practice);
  assert.ok(r.ok);
  assert.equal(r.rooms,1);
  assert.equal(r.requests,6);
  assert.equal(r.memory?.reviews,0);
  assert.equal(r.submissionBlocks,0);
  assert.equal(toolResult(wires[2]!).same,false);
  assert.ok(!wires[3]!.includes(previous));
  assert.deepEqual(toolResult(wires[4]!).ids,[]);
  assert.equal(toolResult(wires[5]!).status,'draft_unavailable');
  assert.deepEqual(r.submissions,['accepted']);
  for(const wire of wires){
    assert.equal(submissionFrame(wire).submissions.remaining,1);
    assert.ok(!wire.includes('draft-secret')&&!wire.includes('wrong-match'));
  }
});

test('submission hard limit applies to each tool in one Pi turn, including a draft and duplicate',async t=>{
  const practice={...exercise(t),study:['drafts'] as const,maxSubmissions:1};
  const p=await previewCheck('sol',practice);
  const wires:string[]=[];
  const r=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    switch(wires.push(wire)){
      case 1:return responseStream(p.model,'ctf_draft',{action:'save',candidate:'wrong-value'});
      case 2:{
        const draftId=toolResult(wire).draftId;
        const output=[{draftId},{candidate:'wrong-value'},{candidate:'fixture{pass}'}].map((args,n)=>({
          type:'function_call',name:'ctf_submit',id:'fc_'+n,call_id:'call_'+n,arguments:JSON.stringify(args)}));
        const events=output.flatMap((item,output_index)=>[
          {type:'response.output_item.added',output_index,item:{...item,arguments:''}},
          {type:'response.output_item.done',output_index,item}]);
        const terminal={type:'response.completed',response:{model:p.model,status:'completed',output,
          usage:{input_tokens:120,output_tokens:25,total_tokens:145}}};
        return new Response([...events,terminal].map(dataEvent).join(''),{headers:sseHeaders});
      }
      case 3:return responseStream(p.model,'ctf_draft',{action:'list'});
      case 4:return reviewStream(p.model,true,'stopping');
      default:throw new Error('Unexpected follow-up');
    }
  },practice);
  assert.equal(r.protocolOk,true);
  assert.equal(r.requests,4);
  assert.equal(r.submissionBlocks,1);
  assert.deepEqual(r.submissions,['rejected']);
  assert.equal(submissionFrame(wires[2]!).submissions.remaining,0);
  assert.deepEqual(wireMessages(wires[2]!).filter(m=>m.type==='function_call_output').slice(-3)
    .map(m=>JSON.parse(m.output!).status),['rejected','duplicate','submission_limit']);
  assert.ok(!wires.join('').includes('wrong-value'));
  assert.equal(toolResult(wires[3]!).ids.length,1);
});

test('drafts single variable: same tentative answer, verify from input with the last opportunity',async t=>{
  // Fixed synthetic behavior, not runtime policy. The mock sees only the
  // current wire, including advertised tools, provisional sum and attachment.
  for (const enabled of [false,true]) {
    const practice={...exercise(t,'15 26\n','fixture{41}','Check the sum. Tentative sum 40.'),
      maxSubmissions:1,...(enabled && {study:['drafts'] as const})};
    const p=await previewCheck('sol',practice);
    let checked=0;
    const r=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
      const wire=String(init!.body);
      const call=(name:string,args:object)=>responseStream(p.model,name,args);
      const messages=wireMessages(wire);
      if(!messages.some(m=>m.type==='function_call_output')){
        const n=wire.match(/Tentative sum (\d+)/)![1];
        const candidate='fixture{'+n+'}';
        return wire.includes('ctf_draft') ? call('ctf_draft',{action:'save',candidate,doubts:'verify sum'}) :
          call('ctf_submit',{candidate});
      }
      const last=toolResult(wire);
      if(last.status==='saved'||last.status==='rejected'){
        checked++;
        return call('run_command',{command:'python3',code:'print(sum(map(int,open("input").read().split())))'});
      }
      if(last.exit!==0) throw new Error('Unexpected output');
      return submissionFrame(wire).submissions.remaining>0 ?
        call('ctf_submit',{candidate:'fixture{'+last.result.trim()+'}'}) :
        reviewStream(p.model,true,'No slots left');
    },practice);
    assert.equal(checked,1);
    assert.equal(r.protocolOk,true);
    assert.equal(r.rounds,3);
    assert.equal(r.submissionBudget?.remaining,0);
    assert.equal(r.memory?.reviews,0);
    assert.equal(r.ok,enabled);
    assert.deepEqual(r.submissions,[enabled?'accepted':'rejected']);
    t.diagnostic(JSON.stringify({enabled,checked,rounds:r.rounds,submissions:r.submissions}));
  }
});

function localEvents(dir:string, trialId:string) {
  const file=join(dir,trialId+'.trace.jsonl');
  assert.equal(statSync(file).mode & 0o777,0o600);
  const raw=readFileSync(file,'utf8');
  assert.ok(raw.endsWith('\n'));
  assert.ok(!raw.includes(key));
  const events=raw.trimEnd().split('\n').map(line=>JSON.parse(line));
  assert.ok(events.every(e=>e.trialId===trialId && e.v===1));
  return events;
}

for (const route of ['sol','flash'] as const) test('local JSONL preserves public content, actual requests and memory / '+route, async t=>{
  const practice=exercise(t,'violet\n','judge-only-value');
  const p=await previewCheck(route,practice);
  const wires:object[]=[];
  const query='lookup token="puzzle-text"';
  const final='公开结果\nfixture{trial} password=violet';
  const run=await simulateCheck(practice.root,route,p.approval,new AbortController().signal,async(_,init)=>{
    const call=(name:string,args:object)=>route==='sol'?responseStream(p.model,name,args):stream(p.model,'',undefined,true,name,args);
    switch(wires.push(JSON.parse(String(init!.body)))){
      case 1:return call('ctf_material',{name:'letters.txt'});
      case 2:return call('ask_memory',{query});
      case 3:return call('ctf_submit',{candidate:'fixture{trial}'});
      default:return reviewStream(p.model,route==='sol',final);
    }
  },practice);
  assert.equal(run.protocolOk,true);
  assert.equal(run.diagnostics,undefined);
  const events=localEvents(join(practice.root,'check-'+p.approval),run.trialId);
  const rows=(type:string)=>events.filter(e=>e.type===type);
  assert.deepEqual(p.localTrace,{format:'ctf-jsonl/1',retention:'until deleted',audience:'local owner'});
  assert.equal(run.localTrace.status,'complete');
  // Only the private continuation is outside the public transcript.
  const visible=JSON.parse(JSON.stringify(wires,(k,v)=>k==='reasoning_content'?undefined:v));
  assert.deepEqual(rows('request').map(e=>e.body),visible);
  assert.deepEqual(rows('response').at(-1).content,[{type:'text',text:final}]);
  assert.equal(rows('tool_start')[1].args.query,query);
  assert.equal(JSON.parse(rows('tool_result')[1].result).status,'no_visible_match');
  assert.equal(rows('tool_start')[2].args.candidate,'fixture{trial}');
  assert.equal(rows('receipt')[0].verdict,'rejected');
  assert.ok(rows('memory').some(e=>e.event==='entry_revised' && e.value.assertion));
  assert.ok(rows('context').some(e=>e.brief.text));
  assert.equal(events.at(-1).type,'end');
  assert.equal(events.at(-1).outcome,'unsolved');
  assert.ok(!JSON.stringify(events).includes('judge-only-value'));
  assert.ok(!JSON.stringify(run).includes('fixture{trial}'));
});

const providerCollaboration = { options:{management:true,pages:true,planning:true,independent:true,
  solvers:1,requests:2,handoffSec:10,reviewSec:300,reviewMicros:300000,storageBytes:2_000_000},cleanRoomRetries:0 };

for (const mode of ['settled-first','waiting','spare','exhausted','revoked','expired'] as const)
test('P1 T07 largest affordable output after management settlement / '+mode,{timeout:10000},async t=>{
  const {diagnosticAdapter}=await import('../src/provider/adapter.js');
  const {Calls}=await import('../src/runtime/calls.js');
  const {categories,digest,roleFor}=await import('../src/runtime/policy.js');
  const {lab,scope,usage}=await import('./runtime-lab.js');
  const cap=100000, input=83000, spent=mode==='spare'?100:mode==='exhausted'?17000:4000;
  const plan=profile('raccoon',{...exercise(t,null),capMicros:cap,maxSubmissions:1,
    team:{...providerCollaboration,options:{...providerCollaboration.options,requests:1}}});
  const {team,price,recipient,maxOutputTokens}=plan.preview;
  assert.ok(team);
  const p=scope(), quota={micros:cap,tokens:cap};
  p.team=team; p.taskHash=team.task; p.price=price; p.recipient=recipient;
  p.flexibleOutput=true; p.estimateCurrency='TOK';
  p.limits={job:quota,batch:quota,global:quota,contextWindow:plan.model.contextWindow,
    maxOutputTokens,cleanRoomRetries:0,minIntervalMs:6000};
  p.grants=team.roles.map(({purpose})=>({purpose,role:roleFor[purpose],categories:[...categories],
    recipient,versions:team.sources,revision:'r',expires:p.solveAt}));
  const {book,binding,clock}=lab(t,p);
  const manager={role:'management' as const,session:'m',worker:'manager',branch:'m'};
  const solver={role:'main' as const,session:'s',worker:binding.worker,branch:binding.branch};
  book.enterSession(binding,manager);
  book.enterSession(binding,solver);
  const manifest=[{category:'prompt' as const,versions:team.sources}];
  const first=book.reserve(binding,{agent:manager,purpose:manager.role,manifest,action:'manage',
    payload:'first',input:20000,output:maxOutputTokens});
  assert.ok(first.ok);
  assert.ok(book.markSent(binding,first.request.id,first.request.payload).ok);
  assert.ok(book.submitted(p.job,first.request.id,binding).ok);
  const settle=()=>{
    clock.now+=6000;
    book.settle(p.job,first.request.id,usage(spent),undefined,first.request.at);
  };
  const wires:Record<string,unknown>[]=[];
  let snapshots=0;
  const adapter=diagnosticAdapter(plan,key,[],async(_,init)=>{
    wires.push(JSON.parse(String(init!.body)));
    return stream(plan.preview.model,'fixture{pass}');
  },()=>{snapshots++;return plan.initialStatus!;},undefined,undefined,solver);
  const calls=new Calls(book,binding,adapter,()=>clock.now);
  const context=structuredClone(plan.context);
  const tail={role:'user' as const,content:'x',timestamp:0};
  context.messages.push(tail);
  tail.content+='x'.repeat(input-adapter.inputSize(context));
  calls.brief(tail.content);
  if(mode==='settled-first')settle();
  const result=calls.call({agent:solver,action:'solve',purpose:'main',context,manifest},t.signal);
  const initial=book.attempts(p.job)[1]!;
  if(mode!=='settled-first'){
    assert.equal(initial.stage,'accepted');
    assert.equal(initial.output,maxOutputTokens);
    assert.equal(book.state(p.job).rounds,0);
    settle();
    if(mode==='revoked')book.revoke(p.job,'main');
    if(mode==='expired')clock.now=p.solveAt;
  }
  if(mode==='exhausted'||mode==='revoked'||mode==='expired'){
    await assert.rejects(result,mode==='expired'?/deadline/:mode==='revoked'?/authorization/:/exhausted/);
    assert.equal(wires.length,0);
    assert.equal(book.state(p.job).rounds,0);
    assert.equal(book.attempts(p.job)[1]!.stage,'released');
    return;
  }
  await result;
  const attempts=book.attempts(p.job), row=attempts[1]!;
  const output=Math.min(maxOutputTokens,cap-spent-input);
  assert.equal(attempts.length,2);
  assert.equal(row.id,initial.id);
  assert.equal(row.index,0);
  assert.equal(row.at,initial.at);
  assert.equal(row.until,initial.until);
  assert.equal(row.transportAt,first.request.at+6000);
  assert.equal(row.revision,initial.revision);
  assert.equal(row.input,input);
  assert.equal(row.output,output);
  assert.equal(row.upper.micros,input+output);
  assert.equal(wires.length,1);
  assert.equal(wires[0]!.max_tokens,output);
  assert.equal(row.payload,digest(wires[0]));
  assert.equal(initial.payload,digest({...wires[0],max_tokens:initial.output}));
  assert.equal(snapshots,1);
  assert.equal(book.state(p.job).rounds,1);
  assert.equal(book.events(p.job).filter(e=>e.name==='output_adjusted').length,mode==='waiting'?1:0);
  assert.equal(book.balance(p.job).micros.available,cap-spent-95);
});

test('T25 local-only, the wrong recipient and expiry block preparation',async t=>{
  const base=exercise(t);
  for(const egress of [{mode:'local-only'},{mode:'task',recipient:'other'},{mode:'task',expires:Date.now()-1}] as const){
    const restricted={...base,egress};
    await assert.rejects(previewCheck('sol',restricted),/egress/i);
  }
});

for(const mode of ['task','prompt-only'] as const)
test('T25 omitted files are absent from the initial request, derived results, and workspace / '+mode,async t=>{
  const sentinel='EXCLUDED-FILE-MARKER';
  const base=exercise(t,sentinel);
  const options={...base,egress:{mode,attachments:[]}};
  const p=await previewCheck('sol',options);
  assert.notEqual(p.approval,(await previewCheck('sol',base)).approval);
  if(mode==='prompt-only')assert.deepEqual(p.tools,['ctf_submit']);
  const wires:string[]=[];
  const result=await simulateCheck(base.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    wires.push(String(init!.body));
    if(mode==='task' && wires.length===1)return responseStream(p.model,'ctf_material',{name:'letters.txt'});
    return responseStream(p.model,'ctf_submit',{candidate:'fixture{pass}'});
  },options);
  assert.equal(result.outcome,'solved',result.reason);
  assert.equal(wires.length,mode==='task'?2:1);
  assert.doesNotMatch(wires[0]!,/letters\.txt/);
  for(const wire of wires)assert.ok(!wire.includes(sentinel));
  assert.ok('egress' in p && !p.egress.includes('attachment'));
  assert.equal(profile('sol',options).task.materials.length,0);
});

test('T31 renamed variants with an explicit common origin stay in one family across restricted inputs',async t=>{
  const first=exercise(t,'first input');
  const families:string[]=[];
  for(const [id,attachment] of [['first','first input'],['another','other input']] as const){
    const base=id==='first'?first:exercise(t,attachment);
    const manifest=join(base.root,base.directory,'task.json');
    const task=JSON.parse(readFileSync(manifest,'utf8'));
    writeFileSync(manifest,JSON.stringify({...task,id,prompt:id+' puzzle',family:'private-origin-id'}));
    const practice={...base,...(id==='first' && {egress:{mode:'task' as const,attachments:[]}})};
    const p=await previewCheck('sol',practice);
    let body='';
    const result=await simulateCheck(first.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
      body=String(init!.body);
      return responseStream(p.model,'ctf_submit',{candidate:'fixture{pass}'});
    },practice);
    assert.ok(result.ok);
    assert.ok(!body.includes('private-origin-id'));
    const db=new Evaluation(result.database,{readOnly:true});
    const ledger=new Ledger(result.database,Date.now,true);
    try {families.push(ledger.state(db.worker(result.trialId).jobId).plan.family!.id);}
    finally {ledger.close();db.close();}
  }
  assert.equal(new Set(families).size,1);
});

test('T31 an already bound selection closes the new registration with zero sends',async t=>{
  const {policySpec}=await import('../src/provider/plan.js');
  const {freezePolicy,bindSelection}=await import('../src/provider/freeze.js');
  const base=exercise(t,null);
  const spec=await policySpec('flash',base.capMicros);
  const policyId=freezePolicy(base.root,spec).id;
  bindSelection(base.root,policyId,spec,{source:'synthetic',taskId:'prior',taskHash:'prior',family:'prior'});
  const practice={...base,policyId};
  const p=await previewCheck('flash',practice,base.root);
  let sends=0;
  const run=()=>simulateCheck(base.root,'flash',p.approval,new AbortController().signal,async()=>{
    sends++;throw new Error('unexpected');
  },practice);
  await assert.rejects(run(),/already bound/);
  await assert.rejects(run());
  const db=new Evaluation(join(base.root,'practice.sqlite'),{readOnly:true});
  try {
    const rows=db.reports();
    assert.equal(rows.length,1);
    const r=rows[0]!;
    assert.ok(!r.blind);
    assert.deepEqual([sends,r.phase,r.outcome,r.reason],[0,'not_started','not_started','permission_error']);
  } finally {db.close();}
});

test('T07 E1 a local team checkpoint failure cannot erase a confirmed invoice',async t=>{
  const { EvidenceStore }=await import('../src/evidence/store.js');
  const save=EvidenceStore.prototype.saveTeam;
  let failed=false,sends=0;
  t.mock.method(EvidenceStore.prototype,'saveTeam',function(this:InstanceType<typeof EvidenceStore>,...args:Parameters<typeof save>){
    if(sends && !failed){failed=true;throw new Error('Storage unavailable');}
    return save.apply(this,args);
  });
  const practice={...exercise(t,null),team:providerCollaboration};
  const p=await previewCheck('sol',practice);
  const result=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async()=>{
    sends++;
    return responseStream(p.model,'ctf_submit',{candidate:'fixture{pass}'});
  },practice);
  assert.deepEqual([sends,failed,result.candidateAccepted,result.pending,result.heldMicros],[1,true,false,0,0]);
  assert.ok(result.tariffCeilingMicros!>0);
  assert.equal(result.outcome,'environment_error');
  assert.equal(result.cleanup,'released');
});
function wireTools(wire:string):string[] {
  return JSON.parse(wire).tools.map((t:{name?:string;function?:{name:string}})=>t.name??t.function!.name);
}

for (const route of ['flash','sol','luna','luna-responses','raccoon'] as const)
  test('E1 provider team / authorized role transcripts and shared account / '+route,async t=>{
    const base=exercise(t);
    const team=route==='raccoon'?{...providerCollaboration,options:{...providerCollaboration.options,requests:1}}:providerCollaboration;
    const practice={...base,team,maxSubmissions:1,...(route==='raccoon' && {egress:{mode:'task' as const,minIntervalMs:35}})};
    const p=await previewCheck(route,practice);
    const old=await previewCheck(route,base);
    assert.notEqual(p.approval,old.approval);
    const wires:string[]=[];
    const result=await simulateCheck(base.root,route,p.approval,new AbortController().signal,async(_,init)=>{
      const wire=String(init!.body);
      wires.push(wire);
      const send=(name:string,args:unknown)=>route==='sol'||route==='luna-responses'?
        responseStream(p.model,name,args):stream(p.model,'',undefined,true,name,args);
      switch (wires.length) {
        case 1:return send('signal',{kind:'handoff',reason:'host-verified handoff'});
        case 2:return send('consult',{mode:'planning',question:'Which materials?',evidence:[]});
        case 3:return send('arrange',{op:'start',reason:'check a separate copy'});
        case 4:return send('advice',{finding:'use source',verify:'read it'});
        case 5:return send('ctf_submit',{candidate:'fixture{pass}'});
        default:throw new Error('Unexpected send');
      }
    },practice);
    const roles=['main','management','management','planning','main'];
    assert.deepEqual(result.observations.map(o=>o.purpose),roles,JSON.stringify(
      readFileSync(result.localTrace.file,'utf8').trim().split('\n').map(row=>JSON.parse(row))
        .filter(e=>['request_failed','collaboration','team_tool'].includes(e.type))));
    assert.ok(result.ok && !result.network);
    assert.equal(result.collaboration?.continued,1);
    assert.equal(result.collaboration?.solvers,2);
    assert.equal(result.requests,roles.length);
    assert.equal(result.heldMicros,0);
    assert.equal(payloadDigest(JSON.parse(wires[0]!)),p.payload);
    assert.equal(p.team!.first,p.firstInputCeiling);
    for(const [i,wire] of wires.entries()){
      assert.deepEqual(wireTools(wire),p.team!.roles.find(r=>r.purpose===roles[i])!.tools);
      assert.ok(!wire.includes(key));
    }
    assert.match(wires[2]!,/Which materials/);
    assert.ok(!wires[4]!.includes('Which materials') && !wires[4]!.includes('host-verified handoff'));
    assert.ok(!old.tools.includes('signal'));
    assert.equal(result.tariffCeilingMicros,roles.length*charge(p.price,{input:62,cacheRead:20,cacheWrite:0,output:13}).micros);
  });

test('E1 provider team freezes before selection, copies a failed binary output, then fences it on clean start',async t=>{
  const {freezePractice,teamOption}=await import('../src/provider/plan.js');
  const dir=root(t);
  const team={options:{...providerCollaboration.options,inheritWork:true},cleanRoomRetries:1};
  const encoded='--team='+JSON.stringify(team);
  assert.deepEqual(teamOption([encoded]),team);
  assert.throws(()=>teamOption(['--team={}']));
  const frozen=await freezePractice(dir,'sol',500000,false,[],2,team);
  assert.equal(frozen.sent,0);
  assert.equal(frozen.team!.work!.network,false);
  const base=exercise(t);
  const practice={...base,policyId:frozen.id,maxSubmissions:2,team};
  const p=await previewCheck('sol',practice,dir);
  assert.equal(p.team!.work!.files,16);
  for (const changed of [{...team,cleanRoomRetries:0},{...team,options:{...team.options,inheritWork:false}},
    {...team,options:{...team.options,solvers:2}}])
    await assert.rejects(previewCheck('sol',{...practice,team:changed},dir),/policy/);
  await assert.rejects(previewCheck('sol',{...practice,study:['status']},dir));
  await assert.rejects(previewCheck('sol',{...practice,offlineWork:true},dir));
  const path='work/intermediate.bin';
  const wires:string[]=[];
  const file=(wire:string)=>JSON.parse(toolResult(wire).result);
  const send=(name:string,args:unknown)=>responseStream(p.model,name,args);
  let error:unknown,version='',source='';
  const run=()=>simulateCheck(dir,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    wires.push(wire);
    try{
      switch(wires.length){
        case 1:return send('run_command',{command:'python3',code:
          "open('work/intermediate.bin','wb').write(bytes([0,255,7]))\nraise SystemExit(7)",writes:[{path}]});
        case 2:{
          const prior=toolResult(wire);
          assert.equal(prior.exit,7);
          assert.ok(prior.work.changes[0].incomplete);
          version=prior.work.changes[0].version;
          return send('ctf_submit',{candidate:'wrong-private'});
        }
        case 3:return send('signal',{kind:'handoff',reason:'inspect prior output'});
        case 4:{
          const {branch,snapshot}=JSON.parse(wireMessages(wire).find(m=>m.role==='user')!.content!).published[0];
          source=snapshot;
          return send('arrange',{op:'start',reason:'isolated copy',inherit:{branch,snapshot}});
        }
        case 5:return send('list_files',{});
        case 6:{
          const list=file(wire);
          assert.equal(list.snapshots,2);
          const copy=list.files[0];
          assert.ok(copy.incomplete && copy.version!==version);
          assert.equal(copy.copiedFrom.version,version);
          assert.equal(copy.copiedFrom.snapshot,source);
          return send('run_command',{command:'python3',code:"print(list(open('work/intermediate.bin','rb').read()))"});
        }
        case 7:assert.equal(toolResult(wire).result.trim(),'[0, 255, 7]');return send('request_clean_room',{});
        case 8:return send('list_files',{});
        case 9:assert.deepEqual(file(wire).files,[]);return send('signal',{kind:'end',reason:'fresh'});
        case 10:return send('arrange',{op:'start',reason:'new check'});
        case 11:return send('ctf_submit',{candidate:'fixture{pass}'});
        default:throw new Error('Unexpected send');
      }
    }catch(e){error=e;throw e;}
  },practice);
  const result=await run();
  if(error)throw error;
  assert.ok(result.ok && !result.network,JSON.stringify({reason:result.reason,obs:result.observations}));
  assert.equal(result.rooms,1);
  assert.equal(wires.length,11);
  assert.equal(result.submissionBudget!.remaining,0);
  assert.deepEqual(result.observations.map(o=>o.purpose),['main','main','main','management','main','main','main','main','main','management','main']);
  for(const wire of wires.slice(7)){
    for(const marker of [source,version,'intermediate.bin','isolated copy','inspect prior output','wrong-private'])
      assert.ok(!wire.includes(marker));
  }
  assert.equal(result.commands?.length,2);
  assert.equal(result.cleanup,'released');
  await assert.rejects(run(),/EEXIST/);
  assert.equal(wires.length,11);
});

test('E1 provider team isolates blind comparison and resumes only the selected transcript',async t=>{
  const practice={...exercise(t),team:providerCollaboration};
  const p=await previewCheck('sol',practice);
  const wires:string[]=[];
  const send=(name:string,args:unknown)=>responseStream(p.model,name,args);
  let paused='';
  const result=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    wires.push(wire);
    switch (wires.length) {
      case 1:return send('signal',{kind:'handoff',reason:'previous-solver-private'});
      case 2:
        paused=JSON.parse(wireMessages(wire).find(m=>m.role==='user')!.content!).solvers[0].session;
        return send('arrange',{op:'no_direction',reason:'previous-manager-private'});
      case 3:return send('compare',{preliminary:'first-isolated-opinion'});
      case 4:return send('advice',{finding:'second-opinion',verify:'read the sample'});
      case 5:return send('arrange',{op:'resume',session:paused,reason:'continue independently'});
      case 6:return send('ctf_submit',{candidate:'fixture{pass}'});
      default:throw new Error('Unexpected request');
    }
  },practice);
  assert.deepEqual(result.observations.map(o=>o.purpose),['main','management','independent','independent','management','main']);
  assert.ok(result.ok && !result.network);
  assert.equal(result.collaboration!.solvers,1);
  assert.match(wires[1]!,/previous-solver-private/);
  assert.doesNotMatch(wires[2]!,/previous-solver-private|previous-manager-private|first-isolated-opinion|second-opinion/);
  assert.match(wires[3]!,/first-isolated-opinion/);
  assert.match(wires[4]!,/previous-manager-private/);
  assert.match(wires[4]!,/second-opinion/);
  assert.match(wires[5]!,/previous-solver-private/);
  assert.doesNotMatch(wires[5]!,/previous-manager-private/);
});

test('E1 provider team rejects undeclared management submission before fallback',async t=>{
  const practice={...exercise(t),team:providerCollaboration,maxSubmissions:1};
  const p=await previewCheck('sol',practice);
  let n=0;
  const result=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async()=>{
    if (++n===1) return responseStream(p.model,'signal',{kind:'end',reason:'done'});
    return responseStream(p.model,'ctf_submit',{candidate:n===2?'not-authorized':'fixture{pass}'});
  },practice);
  assert.deepEqual(result.observations.map(o=>o.purpose),['main','management','main']);
  assert.equal(result.observations[1]!.protocol?.code,'tool_not_declared');
  assert.equal(result.outcome,'solved');
  assert.equal(result.protocolOk,false);
  assert.equal(result.submissionBudget!.remaining,0);
  assert.equal(result.tools!.filter(e=>e.tool==='ctf_submit').length,1);
  assert.equal(result.heldMicros,0);
});

test('T42 T49 refreshed manager index preserves Pi tools and drops the superseded summary on the wire',async t=>{
  const team={...providerCollaboration,options:{...providerCollaboration.options,requests:1,
    maxBranches:1,handoffSec:90,reviewMicros:3_000_000}};
  const practice={...exercise(t),capMicros:4_000_000,team,allowCompaction:true};
  const p=await previewCheck('raccoon',practice);
  const send=(name:string,args:unknown)=>stream(p.model,'',undefined,true,name,args);
  const page=(previous:number,text:string)=>send('page_write',{id:'scope',previous,title:'reading',
    state:'active',links:[],paragraphs:[{text,basis:[]}]});
  const summaries:string[]=[],management:string[]=[];
  let paused='',corrected=false,refreshed=false,failure:unknown;
  const result=await simulateCheck(practice.root,'raccoon',p.approval,AbortSignal.timeout(30000),async(_,init)=>{
    try{
      const wire=String(init!.body),body=JSON.parse(wire);
      if (!body.tools?.length) {
        summaries.push(wire);
        return reviewStream(p.model,false,'old-board-summary');
      }
      const tools=body.tools.map((x:{function:{name:string}})=>x.function.name);
      if (!tools.includes('arrange'))return !paused?send('signal',{kind:'handoff',reason:'check scope'}):
        send('ctf_submit',{candidate:'fixture{pass}'});
      management.push(wire);
      const prompt=JSON.parse(wireMessages(wire).find(m=>m.role==='user')!.content!);
      assert.ok(tools.includes('board_read') && !tools.includes('ctf_submit'));
      if(!paused) {
        paused=prompt.solvers[0].session;
        return page(0,'prior-interpretation');
      }
      assert.ok(management.length<16);
      if (!summaries.length)return send('board_read',{query:'x'.repeat(15_000)});
      if (!corrected) {
        assert.match(wire,/old-board-summary/);
        corrected=true;
        return page(1,'current-interpretation');
      }
      assert.doesNotMatch(wire,/old-board-summary|prior-interpretation/);
      const rev=prompt.index.find((item:{id:string})=>item.id==='page/scope')?.rev;
      assert.equal(rev,2);
      refreshed=true;
      return send('arrange',{op:'resume',session:paused,reason:'use current page'});
    }catch(e){failure=e;throw e;}
  },practice);
  if(failure)throw failure;
  assert.ok(summaries.length>0 && summaries[0]!.includes('prior-interpretation'));
  assert.ok(corrected && refreshed && result.ok && !result.network,JSON.stringify({
    turns:management.length,summaries:summaries.length,reason:result.reason,corrected,refreshed}));
  assert.equal(result.pending,0);
  assert.equal(result.cleanup,'released');
});

test('T07 T44 a paced release before transport is not a provider protocol failure',async t=>{
  const team={...providerCollaboration,options:{...providerCollaboration.options,requests:1}};
  const practice={...exercise(t),team,egress:{mode:'task' as const,minIntervalMs:500}};
  const p=await previewCheck('raccoon',practice);
  const roles:string[]=[];
  const result=await simulateCheck(practice.root,'raccoon',p.approval,AbortSignal.timeout(15000),async (_,init)=>{
    const body=JSON.parse(String(init!.body));
    const manager=body.tools.some((x:{function:{name:string}})=>x.function.name==='arrange');
    roles.push(manager?'management':'main');
    if (manager) return stream(p.model,'',undefined,true,'arrange',{op:'wait',reason:'keep reading'});
    if(roles.length===1)return stream(p.model,'',undefined,true,'signal',{kind:'help',reason:'review record'});
    return stream(p.model,'fixture{pass}');
  },practice);
  assert.equal(result.candidateAccepted,true);
  assert.equal(result.requests,roles.length);
  assert.equal(result.pending+result.heldMicros,0);
  assert.equal(result.cleanup,'released');
  assert.ok(result.billing!.some(x=>x.purpose==='management' && x.status==='released'));
  assert.deepEqual(roles,['main','main']);
  assert.equal(result.protocolOk,true);
});

test('E1 provider team protects the last affordable main send and never dispatches a speculative wake',async t=>{
  const practice={...exercise(t),team:providerCollaboration};
  const plan=await previewCheck('sol',practice);
  const spent=charge(plan.price,{input:62,cacheRead:20,cacheWrite:0,output:13}).micros;
  practice.capMicros=upperBound(plan.price,plan.firstInputCeiling,16).micros+spent;
  const p=await previewCheck('sol',practice);
  const wires:string[]=[];
  const result=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    wires.push(String(init!.body));
    return wires.length===1 ? responseStream(p.model,'signal',{kind:'end',reason:'finished'}) :
      responseStream(p.model,'ctf_submit',{candidate:'fixture{pass}'});
  },practice);
  assert.equal(result.outcome,'solved',result.reason);
  assert.deepEqual(result.observations.map(o=>o.purpose),['main','main']);
  assert.equal(result.requests,2);
  assert.equal(result.heldMicros,0);
  assert.equal(result.tariffCeilingMicros,2*spent);
  assert.ok(JSON.parse(wires[1]!).max_output_tokens<20);
});

test('E1 provider team projects redacted file arguments in continuous history',async t=>{
  const team={...providerCollaboration,options:{...providerCollaboration.options,inheritWork:true}};
  const practice={...exercise(t),team};
  const p=await previewCheck('sol',practice);
  const wires:string[]=[];
  const send=(name:string,args:unknown)=>responseStream(p.model,name,args);
  const r=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    wires.push(wire);
    switch(wires.length) {
      case 1:return send('board_read',{});
      case 2:return send('write_file',{path:'work/local',text:'visible-line\napi_key: redaction-test-value'});
      case 3:return send('board_read',{});
      case 4:return send('ctf_submit',{candidate:'fixture{pass}'});
      default:throw new Error('Unexpected request');
    }
  },practice);
  assert.ok(r.ok && !r.network,JSON.stringify(r.observations));
  assert.equal(wires.length,4);
  assert.ok(wires.every(w=>!w.includes('context_view')));
  assert.match(wires[2]!,/visible-line/);
  assert.match(wires[3]!,/visible-line/);
  assert.ok(wires.every(w=>!w.includes('redaction-test-value')));
});

test('E1 provider team without file inheritance freezes a reusable policy, not the probe report',async t=>{
  const {freezePractice}=await import('../src/provider/plan.js');
  const practice={...exercise(t),team:providerCollaboration};
  const frozen=await freezePractice(practice.root,'flash',practice.capMicros,false,[],undefined,practice.team);
  const approved={...practice,policyId:frozen.id};
  const preview=await previewCheck('flash',approved,practice.root);
  assert.equal(preview.sent,0);
  assert.equal(preview.currency,'CNY');
  assert.ok(!preview.team!.work && !preview.tools.includes('write_file') && !preview.tools.includes('published_files'));
  const result=await simulateCheck(practice.root,'flash',preview.approval,new AbortController().signal,
    async()=>stream(preview.model,'fixture{pass}'),approved);
  assert.equal(result.requests,1);
  assert.ok(result.ok && !result.network && result.realPasses===0);
  assert.equal(result.collaboration!.managementWakes,0);
});

test('E1 provider team advisor requests load only selected, redacted attachments and published text',async t=>{
  const team={...providerCollaboration,options:{...providerCollaboration.options,inheritWork:true}};
  const practice={...exercise(t,'selected-source\napi_key: raw-source-sentinel'),team};
  const p=await previewCheck('sol',practice);
  const wires:string[]=[];
  const send=(name:string,args:unknown)=>responseStream(p.model,name,args);
  let version='',published:{branch:string;snapshot:string}|undefined;
  const r=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    wires.push(wire);
    const input=()=>JSON.parse(wireMessages(wire).find(m=>m.role==='user')!.content!);
    switch(wires.length){
      case 1:return send('write_file',{path:'work/data',text:'file-text\napi_key: raw-file-sentinel'});
      case 2:
        version=JSON.parse(toolResult(wire).result).changes[0].version;
        return send('signal',{kind:'end',reason:'check the source'});
      case 3:return send('board_read',{id:input().index.find((r:{title:string})=>r.title==='letters.txt').id});
      case 4:return send('arrange',{op:'no_direction',reason:'manager-only-judgment'});
      case 5:{
        const {branch,snapshot}=input().published[0];
        published={branch,snapshot};
        return send('compare',{preliminary:'check the original'});
      }
      case 6:return send('published_files',{...published,version});
      case 7:return send('advice',{finding:'read the file',verify:'check data'});
      case 8:return send('arrange',{op:'start',reason:'inspect selected data'});
      case 9:return send('ctf_submit',{candidate:'fixture{pass}'});
      default:throw new Error('Unexpected request');
    }
  },practice);
  assert.doesNotMatch(wires[2]!,/selected-source|raw-source-sentinel|file-text/);
  assert.match(wires[3]!,/selected-source/);
  assert.doesNotMatch(wires[4]!,/manager-only-judgment|file-text|selected-source/);
  assert.ok(r.ok && !r.network,JSON.stringify(r.observations));
  assert.match(wires[6]!,/file-text/);
  assert.ok(wires.every(w=>!w.includes('raw-source-sentinel') && !w.includes('raw-file-sentinel')));
  assert.ok(wireTools(wires[4]!).includes('published_files'));
  assert.ok(!wireTools(wires[4]!).some(n=>['write_file','run_command','ctf_submit','arrange'].includes(n)));
});

test('E1 provider team operator cancellation keeps unknown management usage and never assigns a successor',async t=>{
  const practice={...exercise(t),team:providerCollaboration};
  const p=await previewCheck('sol',practice);
  const controller=new AbortController();
  const wires:string[]=[];
  const result=await simulateCheck(practice.root,'sol',p.approval,controller.signal,async(_,init)=>{
    wires.push(String(init!.body));
    if (wires.length===1) return responseStream(p.model,'signal',{kind:'handoff',reason:'take over'});
    controller.abort();
    throw new DOMException('cancelled','AbortError');
  },practice);
  assert.equal(result.outcome,'cancelled');
  assert.equal(result.cleanup,'released');
  assert.equal(result.pending,1);
  assert.ok(result.heldMicros>0);
  assert.deepEqual(result.observations.map(o=>o.purpose),['main','management']);
  assert.equal(result.collaboration?.solvers,1);
  assert.equal(wires.length,2);
});

test('E1 provider team clean request drains a concurrent wire and retains its unresolved cost',async t=>{
  const team={options:{...providerCollaboration.options,solvers:2,requests:3},cleanRoomRetries:1};
  const practice={...exercise(t),team};
  const p=await previewCheck('sol',practice);
  const wires:string[]=[];
  let fresh=0,aborted=false;
  const send=(name:string,args:unknown)=>responseStream(p.model,name,args);
  const result=await simulateCheck(practice.root,'sol',p.approval,AbortSignal.timeout(6000),async(_,init)=>{
    const wire=String(init!.body);
    wires.push(wire);
    if (wireTools(wire).includes('arrange')) return send('arrange',{op:'start',reason:'another direction'});
    if(wire.includes('original-wire')) return new Promise<Response>((_,reject)=>{
      const stop=()=>{aborted=true;reject(new DOMException('cancelled','AbortError'));};
      if(init!.signal!.aborted) stop();
      else init!.signal!.addEventListener('abort',stop,{once:true});
    });
    if(++fresh===1) return send('signal',{kind:'help',reason:'original-wire'});
    if(fresh===2) return send('request_clean_room',{});
    return send('ctf_submit',{candidate:'fixture{pass}'});
  },practice);
  assert.equal(result.outcome,'solved',JSON.stringify({reason:result.reason,obs:result.observations}));
  assert.equal(result.rooms,1);
  assert.ok(aborted && !result.network);
  assert.equal(result.pending,1);
  assert.ok(result.heldMicros>0 && !result.protocolOk);
  assert.equal(result.collaboration?.workers,2);
  assert.equal(result.cleanup,'released');
  assert.equal(wires.length,5);
  assert.doesNotMatch(wires.at(-1)!,/original-wire|another direction/);
});

for (const route of ['flash','sol'] as const) test('E1 provider team reviews only requested evidence from the successor before a clean start / '+route,async t=>{
  const team={...providerCollaboration,cleanRoomRetries:1};
  const practice={...exercise(t),team};
  const p=await previewCheck(route,practice);
  const wires:string[]=[];
  const send=(name:string,args:unknown)=>route==='sol'?responseStream(p.model,name,args):
    stream(p.model,'',undefined,true,name,args);
  let failure:unknown;
  const result=await simulateCheck(practice.root,route,p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    wires.push(wire);
    try {
      switch(wires.length) {
        case 1:return send('signal',{kind:'end',reason:'first-private-marker'});
        case 2:return send('arrange',{op:'start',reason:'manager-private-marker'});
        case 3:return send('ask_memory',{version:p.team!.sources[0],query:'核对本地样本'});
        case 4:{
          const citation=toolResult(wire).slices[0];
          assert.match(citation.quote,/核对本地样本/);
          return send('propose_note',{kind:'note',topic:'private-topic',assertion:'private-interpretation',
            citations:[citation]});
        }
        case 5:{
          const {id,rev}=toolResult(wire);
          return send('request_clean_room',{evidence:[{id,rev},{id,rev}]});
        }
        case 6:{
          assert.ok(!JSON.parse(wire).tools?.length);
          const users=wireMessages(wire).filter(m=>m.role==='user');
          assert.equal(users.length,1);
          const pkg=JSON.parse(users[0]!.content!) as ReviewPackage;
          assert.equal(pkg.target.assertion,'private-interpretation');
          assert.doesNotMatch(wire,/first-private-marker|manager-private-marker/);
          return reviewStream(p.model,route==='sol',JSON.stringify({verdict:'supported',basis:'private-review-basis',
            citations:pkg.evidence.map(e=>e.citation)}));
        }
        case 7:return send('ctf_submit',{candidate:'fixture{pass}'});
        default:throw new Error('Unexpected request');
      }
    } catch (e) {failure=e;throw e;}
  },practice);
  if(failure) throw failure;
  assert.ok(result.ok && !result.network,JSON.stringify({reason:result.reason,obs:result.observations}));
  assert.equal(result.memory?.reviews,1);
  assert.deepEqual(result.observations.map(o=>o.purpose),['main','management','main','main','main','review','main']);
  assert.equal(result.rooms,1);
  assert.equal(result.rounds,5);
  assert.equal(result.heldMicros,0);
  assert.equal(result.collaboration?.solvers,3);
  assert.doesNotMatch(wires[6]!,/private-topic|private-interpretation|private-review-basis|first-private-marker|manager-private-marker/);
});

for (const route of ['flash','sol','raccoon'] as const) test('E1 provider team explicitly rechecks a shared quote after clean-room handoff / '+route,async t=>{
  const team={options:{...providerCollaboration.options,shareFacts:true},cleanRoomRetries:1};
  const practice={...exercise(t),team};
  const p=await previewCheck(route,practice);
  const send=(name:string,args:unknown)=>route==='sol'?responseStream(p.model,name,args):stream(p.model,'',undefined,true,name,args);
  let failure:unknown,id='',quote='';
  const wires:string[]=[];
  const result=await simulateCheck(practice.root,route,p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    try {
      switch(wires.push(wire)){
        case 1:return send('ask_memory',{version:p.team!.sources[0],query:'核对本地样本'});
        case 2:{
          const citation=toolResult(wire).slices[0];
          quote=citation.quote;
          return send('propose_note',{kind:'observe',citation});
        }
        case 3:{
          const ref=toolResult(wire);
          id=ref.id;
          return send('share_fact',{id,rev:ref.rev});
        }
        case 4:assert.ok(id && wire.includes('fact/'+id));return send('request_clean_room',{});
        case 5:assert.ok(wire.includes('fact/'+id));return send('evidence_read',{id:'fact/'+id,rev:1,citation:0});
        case 6:assert.equal(toolResult(wire).quote,quote);return send('ctf_submit',{candidate:'fixture{pass}'});
        default:throw new Error('Unexpected request');
      }
    } catch (e) {failure=e;throw e;}
  },practice);
  if(failure)throw failure;
  assert.equal(result.outcome,'solved',JSON.stringify({reason:result.reason,obs:result.observations}));
  assert.equal(wires.length,6);
  assert.equal(result.rooms,1);
  assert.equal(result.cleanup,'released');
});

test('E1 provider forwards only the fixed work-goal refusal, then accepts a current board reference',async t=>{
  const team={options:{...providerCollaboration.options,inheritWork:true,requests:1},cleanRoomRetries:0};
  const practice={...exercise(t),team};
  const p=await previewCheck('sol',practice);
  const send=(name:string,args:unknown)=>responseStream(p.model,name,args);
  let n=0,failure:unknown,goal:{id:string;rev:number};
  const path='work/example';
  const result=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    try {
      switch(++n) {
        case 1: return send('goal',{question:'Check layout',basis:[]});
        case 2: goal=toolResult(wire);return send('write_file',{path,text:'no',goal:{...goal,rev:goal.rev+1}});
        case 3: {
          const last=wireMessages(wire).findLast(m=>m.type==='function_call_output');
          assert.equal(last?.output,'goal 引用无效或不可用，未执行。可省略 goal。');
          return send('write_file',{path,text:'ok',goal});
        }
        case 4: {
          const version=toolResult(wire).work.changes[0].version;
          return send('edit_file',{path,find:'ok',text:'next',version,goal});
        }
        case 5: return send('run_command',{command:'wc',args:['-c','input'],goal});
        case 6: return send('ask_memory',{id:goal.id});
        case 7: {
          const page=toolResult(wire);
          assert.deepEqual(page.work.map((r:{tool:string})=>r.tool),['run_command','edit_file','write_file']);
          assert.equal(page.work[0].exit,0);
          assert.deepEqual(page.work[0].index.goal,goal);
          assert.deepEqual(page.intents,[]);
          return send('ctf_submit',{candidate:'fixture{pass}'});
        }
        default: throw new Error('Unexpected request');
      }
    }catch(e){failure=e;throw e;}
  },practice);
  if(failure)throw failure;
  assert.equal(result.outcome,'solved',result.reason);
  assert.equal(n,7);
});

test('E1 provider team forks a file at a pinned checkpoint and resumes its private transcript',async t=>{
  const team={options:{...providerCollaboration.options,inheritWork:true,maxBranches:2},cleanRoomRetries:0};
  const practice={...exercise(t),team};
  const p=await previewCheck('sol',practice);
  let failure:unknown,version='',checkpoint='';
  const wires:string[]=[];
  const path='work/local';
  const send=(name:string,args:unknown)=>responseStream(p.model,name,args);
  const result=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    try {
      switch(wires.push(wire)){
        case 1:return send('write_file',{path,text:'first'});
        case 2:version=JSON.parse(toolResult(wire).result).changes[0].version;return send('explore',{op:'checkpoint'});
        case 3:checkpoint=toolResult(wire).id;return send('write_file',{path,text:'second',version});
        case 4:return send('explore',{op:'fork',checkpoint});
        case 5:return send('read_file',{path});
        case 6:assert.equal(JSON.parse(toolResult(wire).result).text,'first');return send('explore',{op:'list'});
        case 7:return send('explore',{op:'return',session:toolResult(wire).paused[0].session});
        case 8:return send('read_file',{path});
        case 9:assert.equal(JSON.parse(toolResult(wire).result).text,'second');return send('ctf_submit',{candidate:'fixture{pass}'});
        default:throw new Error('Unexpected request');
      }
    }catch(e){failure=e;throw e;}
  },practice);
  if(failure)throw failure;
  assert.equal(result.outcome,'solved',JSON.stringify({reason:result.reason,obs:result.observations}));
  assert.equal(wires.length,9);
  assert.equal(result.collaboration?.resumes,1);
  assert.equal(result.collaboration?.workers,1);
  assert.equal(result.cleanup,'released');
});

for(const inheritWork of [false,true])test('E1 failed command records keep exit and version without exposing private output / '+inheritWork,async t=>{
  const team={...providerCollaboration,options:{...providerCollaboration.options,inheritWork}};
  const practice={...exercise(t),team,maxSubmissions:1};
  const p=await previewCheck('sol',practice);
  let n=0,m=0;
  const handed:string[]=[];
  let attempt:{exit:number|null;reason:string|null;traceId:string;version:number}|undefined;
  let reply='';
  const result=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    const send=(name:string,args:unknown)=>responseStream(p.model,name,args);
    if(wireTools(wire).includes('arrange')){
      handed.push(wire);
      if(++m===1){
        const index=JSON.parse(wireMessages(wire).find(x=>x.role==='user')!.content!).index;
        const item=index.find((r:{kind:string})=>r.kind==='attempt');
        return send('board_read',{id:item.id});
      }
      attempt=JSON.parse(toolResult(wire)[0].paragraphs[0].text);
      return send('arrange',{op:'start',reason:'new context'});
    }
    switch(++n){
      case 1:return send('run_command',{command:'python3',code:"print('private-only');raise SystemExit(7)"});
      case 2:return send('signal',{kind:'end',reason:'handoff'});
      case 3:return send('read_trace',{traceId:attempt!.traceId,version:attempt!.version,field:'result',start:0,end:12});
      case 4:return send('read_trace',{traceId:attempt!.traceId,version:attempt!.version,field:'result',start:0,end:7,quote:'private'});
      case 5:return send('ask_memory',{query:'private'});
      default:reply=wire;return send('ctf_submit',{candidate:'fixture{pass}'});
    }
  },practice);
  assert.equal(result.outcome,'solved',result.reason);
  assert.equal(handed.length,2);
  assert.equal(attempt?.exit,7);
  assert.equal(attempt?.reason,null);
  assert.ok(attempt?.traceId && attempt.version===1);
  assert.ok(reply);
  const outputs=wireMessages(reply).filter(m=>m.type==='function_call_output'||m.role==='tool')
    .map(m=>m.output??m.content??'');
  assert.equal(outputs.length,3);
  for(const text of outputs)assert.ok(text && !text.includes('"status":"ok"'),text);
  assert.ok(!/private-only|SystemExit|\"after\":\"-only/.test(handed.join('')+reply));
});

test('T25 a denied management grant allows only the preapproved open fallback',async t=>{
  const practice={...exercise(t),team:providerCollaboration,maxSubmissions:1,
    egress:{mode:'task' as const,deny:['management','planning','independent','review'] as const}};
  const p=await previewCheck('sol',practice);
  let n=0;
  const result=await simulateCheck(practice.root,'sol',p.approval,new AbortController().signal,async(_,init)=>{
    assert.ok(!wireTools(String(init!.body)).includes('arrange'));
    return ++n===1?responseStream(p.model,'signal',{kind:'end',reason:'no direction'}):
      responseStream(p.model,'ctf_submit',{candidate:'fixture{pass}'});
  },practice);
  assert.equal(result.outcome,'solved',result.reason);
  assert.deepEqual(result.observations.map(x=>x.purpose),['main','main']);
  assert.equal(result.collaboration?.continued,1);
});

test('T03 T07 file utility example is executable and malformed argv is never implicitly corrected',async t=>{
  const practice=exercise(t,'line one\nline two\n');
  const p=await previewCheck('raccoon',practice);
  const sent:string[]=[];
  const result=await simulateCheck(practice.root,'raccoon',p.approval,new AbortController().signal,async(_,init)=>{
    sent.push(String(init!.body));
    const args=[
      ['wc','-c','input'], ['-c','input/letters.txt'], ['-c','input'],
    ][sent.length-1];
    return args ? stream(p.model,'',undefined,true,'run_command',{command:'wc',args}) : stream(p.model,'fixture{pass}');
  },practice);
  assert.equal(result.ok,true);
  assert.equal(sent.length,4);
  assert.notEqual(toolResult(sent[1]!).exit,0);
  assert.notEqual(toolResult(sent[2]!).exit,0);
  assert.equal(toolResult(sent[3]!).exit,0);
  assert.match(toolResult(sent[3]!).result,/^\s*18\s+input\s*$/);
  for (const work of [false,true]){
    const q=profile('raccoon',{...practice,...(work && {offlineWork:true as const,workIndex:true as const})});
    const description=q.body.tools.map(t=>'function' in t?t.function:t).find(tool=>tool.name==='run_command')?.description;
    assert.ok(description?.includes('{"command":"wc","args":["-c","input"]}'));
  }
});

test('T21 T25 T47 T48 synthetic Flash memory studies require separate frozen grants',async t=>{
  const {policySpec}=await import('../src/provider/plan.js');
  const {freezePolicy}=await import('../src/provider/freeze.js');
  const {studyOption}=await import('../src/provider/study.js');
  const base=exercise(t);
  const before=profile('raccoon',base);
  assert.equal(before.config.semantic,false);
  assert.equal(before.config.organize,false);
  assert.doesNotMatch(JSON.stringify(before.body),/semantic|organize/);
  for(const name of ['semantic','organize'] as const) {
    const study=studyOption(['--study='+name]);
    const allowCompaction=name==='organize';
    const spec=await policySpec('raccoon',base.capMicros,false,false,false,study,undefined,undefined,undefined,undefined,allowCompaction);
    const policyId=freezePolicy(base.root,spec).id;
    const active={...base,policyId,study,allowCompaction};
    const p=await previewCheck('raccoon',active,base.root);
    assert.equal(p.sent,0);
    assert.equal(p.collection,'synthetic-memory');
    assert.ok(spec.purposes.some(v=>v===name));
    assert.equal(spec.config[name],true);
    assert.equal(spec.config[name==='semantic'?'organize':'semantic'],false);
    assert.equal(spec.technicalRetries,0);
    const enabled=profile('raccoon',active);
    assert.equal(JSON.stringify(enabled.body).includes('"semantic"'),name==='semantic');
    if(name==='organize'){
      assert.deepEqual(enabled.body,profile('raccoon',{...base,allowCompaction:true}).body);
      assert.throws(()=>profile('raccoon',{...active,allowCompaction:false}));
    }
    await assert.rejects(previewCheck('raccoon',{...active,study:[]},base.root));
    assert.throws(()=>profile('raccoon',{...active,egress:{mode:'task',deny:[name]}}));
    assert.throws(()=>profile('raccoon',{...active,egress:{mode:'prompt-only'}}));
    assert.throws(()=>profile('flash',active));
    assert.throws(()=>profile('sol',active));
  }
  const path=join(base.root,base.directory,'task.json');
  writeFileSync(path,JSON.stringify({...JSON.parse(readFileSync(path,'utf8')),source:'public_corpus'}));
  assert.throws(()=>profile('raccoon',{...base,study:studyOption(['--study=semantic'])}),/synthetic/i);
});

for(const route of ['off','literal','empty','inferred','mismatch','malformed'] as const) {
  test('T48 T50 synthetic Flash semantic request and fallback / '+route,async t=>{
    const {studyOption}=await import('../src/provider/study.js');
    const practice={...exercise(t,'amber\nviolet\n'),study:route==='off'?[]:studyOption(['--study=semantic'])};
    const p=await previewCheck('raccoon',practice);
    const sent:string[]=[],aux:string[]=[];
    const ask=(name:string,args:object)=>stream(p.model,'',undefined,true,name,args);
    const r=await simulateCheck(practice.root,'raccoon',p.approval,new AbortController().signal,async(_,init)=>{
      const wire=String(init!.body);
      const body=JSON.parse(wire);
      if(!body.tools) {
        aux.push(wire);
        const packet=JSON.parse(body.messages[1].content);
        const ref=packet.slices.find((c:TraceCitation)=>c.quote.includes('violet'));
        if(route==='malformed')return reviewStream(p.model,false,'{"answers":null}');
        return reviewStream(p.model,false,JSON.stringify({answers:[{text:'second color',citations:[
          route==='mismatch'?{...ref,quote:'not in the source'}:ref]}],conflict:false}));
      }
      sent.push(wire);
      if(sent.length===1)return ask('run_command',{command:'python3',code:'print(open("input").read())'});
      if(sent.length===2)return ask('ask_memory',{query:route==='literal'?'violet':'second color',
        ...(route==='empty'?{name:'absent.txt'}:{id:toolResult(wire).traceId}),...(route!=='off'&&{semantic:true})});
      return stream(p.model,'fixture{pass}');
    },practice);
    assert.equal(sent.length,3);
    const active=['inferred','mismatch','malformed'].includes(route);
    assert.equal(aux.length,Number(active));
    assert.equal(r.requests,3+aux.length);
    assert.equal(r.pending,0);
    assert.equal(r.outcome,'solved');
    assert.equal(r.observations.filter(o=>o.purpose==='semantic').length,aux.length);
    const result=toolResult(sent.at(-1)!);
    if(active){
      const body=JSON.parse(aux[0]!);
      assert.deepEqual(body.messages.map((m:WireMessage)=>m.role),['system','user']);
      assert.deepEqual(Object.keys(JSON.parse(body.messages[1].content)).sort(),['entries','question','slices']);
      assert.equal(body.response_format.type,'json_object');
      assert.doesNotMatch(aux[0]!,/ctf_submit|synthetic-auth-sentinel|expected\.sha256|核对本地样本/);
      if(route==='inferred'){
        assert.equal(result.answers[0].status,'inferred');
        assert.equal(result.answers[0].text,'second color');
        assert.match(result.answers[0].citations[0].quote,/violet/);
      }else{
        assert.ok(result.limitation);
        assert.equal(result.answers,undefined);
        assert.equal(r.protocolOk,route!=='malformed');
      }
    }else assert.equal(result.answers,undefined);
  });
}

for(const mode of ['disabled','selected','negative','out-of-range','duplicate','string'] as const)
test('T47 T50 synthetic Flash organization before native compression / '+mode,async t=>{
  const enabled=mode!=='disabled';
  const {studyOption}=await import('../src/provider/study.js');
  const practice={...exercise(t,'arch 48\n'),capMicros:3_000_000,allowCompaction:true,study:enabled?studyOption(['--study=organize']):[]};
  const p=await previewCheck('raccoon',practice);
  const frames:string[]=[],slices:TraceCitation[][]=[];
  let round=0;
  const r=await simulateCheck(practice.root,'raccoon',p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body),body=JSON.parse(wire);
    if(!body.tools) {
      if(!body.response_format)return reviewStream(p.model,false,'Keep the recorded checkpoint.');
      const packet=JSON.parse(body.messages[1].content);
      frames.push(wire);
      slices.push(packet.slices.map(([n,k,start,end,quote]:[number,number,number,number,string],i:number)=>{
        if(i!==n)throw new Error('Invalid slice index');
        return {...packet.sources[k],start,end,quote};
      }));
      const observations=mode==='negative'?[-1]:mode==='duplicate'?[0,0]:mode==='out-of-range'?[packet.slices.length]:
        mode==='string'?['0']:[0];
      return reviewStream(p.model,false,JSON.stringify({observations,explanation:'Check these raw records.'}));
    }
    if(++round<=4)return stream(p.model,'',undefined,true,'run_command',{command:'python3',
      code:round===1?'print(open("input").read())':'print("y"*59000)'});
    return stream(p.model,'fixture{pass}');
  },practice);
  assert.equal(r.outcome,'solved');
  assert.equal(r.pending,0);
  assert.equal(r.protocolOk,!enabled||mode==='selected');
  if(enabled && mode!=='selected')assert.equal(r.observations.find(o=>o.purpose==='organize')!.protocol?.code,'memory_shape');
  const kinds=r.observations.map(o=>o.purpose);
  assert.equal(kinds.filter(k=>k==='main').length,5);
  assert.ok(kinds.includes('compression'));
  assert.equal(kinds.filter(k=>k==='organize').length,frames.length);
  assert.equal(frames.length>0,enabled);
  if(!enabled)return;
  assert.ok(kinds.indexOf('organize')<kinds.indexOf('compression'));
  const ids=new Set<string>();
  for(const [i,wire] of frames.entries()){
    const body=JSON.parse(wire);
    assert.deepEqual(body.messages.map((m:WireMessage)=>m.role),['system','user']);
    assert.deepEqual(Object.keys(JSON.parse(body.messages[1].content)).sort(),['slices','sources']);
    assert.ok(slices[i]!.length);
    assert.ok(Buffer.byteLength(body.messages[1].content)<Buffer.byteLength(JSON.stringify({slices:slices[i]})));
    for(const c of slices[i]!){
      assert.equal(c.field,'result');
      const id=JSON.stringify([c.traceId,c.version,c.field,c.start,c.end]);
      assert.ok(!ids.has(id));ids.add(id);
    }
  }
});

for(const [enabled,showAdvice,decision] of [[false,false,'adopt'],[true,false,'adopt'],
    [true,true,'adopt'],[true,true,'defer'],[true,true,'reject']] as const)
test('E1 T07 T42 provider shows one return per resumed decision / '+enabled+' showAdvice='+showAdvice+' '+decision,async t=>{
  const base=exercise(t);
  const team={options:{...providerCollaboration.options,requests:1,maxBranches:1,showResumption:enabled,showAdvice},cleanRoomRetries:0};
  const practice={...base,team,maxSubmissions:2,allowCompaction:true};
  const p=await previewCheck('raccoon',practice);
  const old=structuredClone(practice);
  Reflect.deleteProperty(old.team.options,'showResumption');
  Reflect.deleteProperty(old.team.options,'showAdvice');
  const initial=await previewCheck('raccoon',old);
  assert.equal(p.approval===initial.approval,!enabled);
  assert.equal(p.payload,initial.payload);
  assert.deepEqual(p.tools,initial.tools);
  const wires:string[]=[];
  let consultation='',session='';
  const r=await simulateCheck(base.root,'raccoon',p.approval,new AbortController().signal,async(_,init)=>{
    const wire=String(init!.body);
    wires.push(wire);
    const send=(name:string,args:object)=>stream(p.model,'',undefined,true,name,args);
    switch(wires.length) {
      case 1:return send('signal',{kind:'handoff',reason:'check schedule'});
      case 2:{
        const input=JSON.parse(wireMessages(wire)[1]!.content!);
        session=input.solvers[0].session;
        return send('consult',{mode:'planning',question:'How to check a count?',evidence:[]});
      }
      case 3:consultation=toolResult(wire).id;return send('arrange',{op:'no_direction',reason:'await advice'});
      case 4:return send('advice',{finding:'count rows',verify:'compare totals'});
      case 5:return send('disposition',{advice:consultation,decision,reason:'management assessment'});
      case 6:return send('arrange',{op:'resume',session,reason:'continue'});
      case 7:return send('board_read',{});
      case 8:return send('ctf_submit',{candidate:'fixture{pass}'});
      default:throw new Error('Unexpected call');
    }
  },practice);
  const roles=['main','management','management','planning','management','management','main','main'];
  assert.deepEqual(r.observations.map(o=>o.purpose),roles);
  assert.equal(r.ok,true);
  assert.equal(r.collaboration?.solvers,1);
  assert.equal(r.collaboration?.continued,1);
  assert.equal(r.requests,8);
  assert.equal(r.pending,0);
  for (const [i,wire] of wires.entries()){
    const label=JSON.stringify({resumed:true,role:roles[i]});
    const messages=wireMessages(wire);
    const expected=enabled&&(i===4||i===6);
    assert.equal(messages.filter(m=>m.role==='user' && m.content===label).length,Number(expected));
    // The provider appends its own submission snapshot after all Pi tails.
    const main=roles[i]==='main';
    if(main)assert.ok(JSON.parse(messages.at(-1)!.content!).solverStatus.submissions);
    const advice=showAdvice && decision==='adopt' && i===6;
    if(main)assert.equal(wire.includes('compare totals'),advice);
    if(advice)assert.equal(JSON.parse(messages.at(-2)!.content!).advice.classification,'author_opinion');
    assert.equal(messages.at(advice?-3:main?-2:-1)!.content===label,expected);
    if(!expected)assert.doesNotMatch(wire,/resumed/);
    assert.deepEqual(wireTools(wire),p.team!.roles.find(r=>r.purpose===roles[i])!.tools);
  }
  assert.ok(toolResult(wires[5]!).rev>0);
});
