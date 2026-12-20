import assert from 'node:assert/strict';
import { test } from 'node:test';
import { diagnosticAdapter, type Observation } from '../src/provider/adapter.js';
import { profile } from '../src/provider/plan.js';
import { eventResponse, responseLimits } from '../src/provider/sse.js';
import { Calls, Refusal } from '../src/runtime/calls.js';
import { digest } from '../src/runtime/policy.js';
import { lab, scope } from './runtime-lab.js';

const plan = profile('raccoon');
const envelope = { model: plan.preview.model, id: 'synthetic' };
const counters = { prompt_tokens: 35, completion_tokens: 9, total_tokens: 44 };
const expected = { input: 35, output: 9, cacheRead: 0, cacheWrite: 0 };
const data = (value: object) => 'data: ' + JSON.stringify({ ...envelope, ...value }) + '\n\n';
const tool = data({ choices: [{ index: 0, delta: { tool_calls: [{ id: 'call-a', index: 0, type: 'function',
  function: { name: 'ctf_submit', arguments: JSON.stringify({ candidate: 'SAMPLE' }) } }] }, finish_reason: null }] });
const terminal = data({ choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }] });
const invoice = { choices: [{ index: 0, delta: {}, finish_reason: null }], usage: counters };
const bill = data(invoice);
const conflict = data({ ...invoice, usage: { prompt_tokens: 35, completion_tokens: 10, total_tokens: 45 } });
const done = 'data: [DONE]\n\n';

const partial=data({choices:[{index:0,delta:{role:'assistant',content:'example'},finish_reason:null}]});
const pairRoute={...plan,preview:{...plan.preview,experiment:{
    ordinal:0,network:false,template:'fixture',repeat:0,arm:'A',finishPair:true as const,
    maxDurationSec:10,totalMicros:500000,cleanRoomRetries:0}}};
for(const mode of ['ok','off','no-headers','no-event','wrong-model','bad-delta','cancel','revoke','expired','archive'] as const)
test('T07 T25 T44 finishPair records only a verified live submission before the invoice / '+mode,async t=>{
  const p=scope(),version=digest(plan.task.prompt);
  p.recipient=plan.preview.recipient;
  p.price=plan.preview.price;
  p.estimateCurrency=plan.preview.currency;
  p.grants=p.grants.filter(g=>g.purpose==='main').map(g=>({...g,recipient:p.recipient,versions:[version]}));
  p.limits.maxOutputTokens=plan.model.maxTokens;
  if(plan.config.maxRounds!==undefined)p.limits.maxRounds=plan.config.maxRounds;
  const {book,binding,clock}=lab(t,p);
  const controller=new AbortController();
  let reads=0,submissions=0;
  let during:ReturnType<typeof book.attempts>[number]|undefined;
  const adapter=diagnosticAdapter(mode==='off'?plan:pairRoute,'synthetic-only',[],async()=>{
    if(mode==='no-headers')throw new Error('No response');
    const frame=mode==='no-event'?': keepalive\n\n':mode==='wrong-model'?tool.replace(envelope.model,'other-model'):
      mode==='bad-delta'?data({choices:[{index:0,delta:{content:42},finish_reason:null}]}):tool;
    return new Response(new ReadableStream<Uint8Array>({
      pull(source){
        if(++reads===1){
          if(mode==='cancel')controller.abort();
          if(mode==='revoke')book.revoke(p.job,'main');
          if(mode==='expired')clock.now=p.solveAt;
          source.enqueue(Buffer.from(frame));
          return;
        }
        during=book.attempts(p.job)[0];
        if(mode!=='no-event')source.enqueue(Buffer.from(terminal+bill+done));
        source.close();
      },
    },{highWaterMark:0}),{headers:{'Content-Type':'text/event-stream'}});
  });
  const calls=new Calls(book,binding,adapter,()=>clock.now);
  const result=calls.call({purpose:'main',action:'one',context:plan.context,manifest:[{category:'prompt',versions:[version]}],
    delivery:{inline:[{fieldHash:digest('prompt'),version,start:0,end:Buffer.byteLength(plan.task.prompt)}]},
    onSubmission:()=>{submissions++;if(mode==='archive')throw new Error('Checkpoint unavailable');}},controller.signal);
  const ok=mode==='ok'||mode==='off';
  if(ok)await result;
  else if(mode==='archive')await assert.rejects(result,/archive/);
  else await assert.rejects(result);
  const rows=book.attempts(p.job),row=rows[0]!;
  assert.equal(rows.length,1);
  assert.equal(!!during?.archived,mode==='ok');
  assert.ok(!during?.delivered && !during?.usage && !during?.actual && !during?.visible);
  assert.equal(submissions,Number(ok||mode==='archive'));
  assert.equal(!!row.submitted,ok||mode==='archive');
  assert.equal(!!row.archived,ok);
  assert.equal(!!row.delivered,ok);
  if(ok||mode==='archive')assert.deepEqual(row.usage,expected);
});

async function deadlineRun(mode:string,wire=partial,coalesced=false) {
  const route=mode==='off'?plan:pairRoute;
  const observations:Observation[]=[];
  if(mode==='prior-failure')observations.push({fault:'network'});
  const controller=new AbortController(), deadline=new Refusal('deadline');
  const abort=()=>controller.abort(mode==='manual'?new Refusal('aborted'):deadline);
  let reads=0,cancels=0;
  const adapter=diagnosticAdapter(route,'synthetic-only',observations,async(_,init)=>{
    const body=new ReadableStream<Uint8Array>({
      start(source) {
        // Native fetch can terminate the reader with the signal reason
        // before our cancel listener runs. This proves client state only.
        if(mode==='fetch-first')init!.signal!.addEventListener('abort',()=>source.error(init!.signal!.reason),{once:true});
      },
      pull(source) {
        if (++reads===1) {
          source.enqueue(Buffer.from(wire));
          if(coalesced)queueMicrotask(function stop(){
            if (observations[0]?.sseEvents)abort();
            else queueMicrotask(stop);
          });
          return;
        }
        if (mode==='network')source.error(new Error('closed by upstream'));
        if (mode==='eof')source.close();
        queueMicrotask(abort);
        return new Promise<void>(()=>{});
      },
      cancel() {
        cancels++;
        if(mode==='cancel-failed')throw new Error('cancel failed');
        if(mode==='cancel-same')throw deadline;
        if(mode==='cancel-unknown')return new Promise<void>(()=>{});
      },
    },{highWaterMark:0});
    return new Response(body,{status:mode==='other-status'?201:200,headers:{'Content-Type':'text/event-stream'}});
  },undefined,undefined,undefined,undefined,mode==='prior-failure'?()=>observations[0]:undefined);
  const quote=adapter.authorize(route.context,route.preview.capMicros,'main');
  const now=Date.now();
  const invoice=await adapter.send(route.context,{...quote,id:'local-request',purpose:'main',
    job:'job',epoch:0,branch:'branch',index:0,revision:'test',upper:route.preview.reserve,
    at:now-1000,until:mode==='early'?now+10000:now,stage:'permitted',action:'test',manifest:[]},
    controller.signal,()=>{},undefined,mode==='untrusted'?undefined:()=>mode!=='external' && controller.signal.reason===deadline);
  const observation=observations.at(-1)!;
  assert.equal(observations.length,mode==='prior-failure'?2:1);
  assert.equal(observation.fault,'aborted');
  assert.equal(invoice.reply.stopReason,'error');
  assert.equal(reads,coalesced?1:2);
  assert.equal(cancels,['network','fetch-first','eof'].includes(mode)?0:1);
  return {observation,invoice,now};
}

for(const mode of ['ok','fetch-first'])
test('T44 finishPair identifies a local solve deadline only after client termination / '+mode,async()=>{
  const {observation,invoice,now}=await deadlineRun(mode);
  assert.equal(invoice.usage,null);
  assert.equal(observation.deadlineBlock,undefined);
  assert.equal(observation.localEnd?.requestId,'local-request');
  assert.equal(observation.localEnd?.kind,'deadline');
  assert.ok(observation.localEnd!.at>=now);
});

for(const mode of ['manual','ok','prior-failure'])
test('T44 an unrelated abort after a length frame cannot seal the pair / '+mode,async()=>{
  const truncated=data({choices:[{index:0,delta:{},finish_reason:'length'}]});
  const {observation,invoice}=await deadlineRun(mode,tool+truncated+bill);
  assert.equal(observation.localEnd,undefined);
  assert.deepEqual(invoice.usage,expected);
  assert.deepEqual(invoice.reply.content,[]);
});

for(const mode of ['off','manual','external','untrusted','early','network','eof','other-status',
  'prior-failure','cancel-failed','cancel-same','cancel-unknown'])
test('T44 finishPair needs an internal deadline and confirmed body termination / '+mode,async()=>{
  const {observation,invoice}=await deadlineRun(mode);
  assert.equal(observation.localEnd,undefined);
  assert.equal(invoice.usage,null);
  if(mode==='off'||mode==='untrusted')assert.equal(observation.deadlineBlock,undefined);
  else assert.ok(observation.deadlineBlock,mode);
  if(mode==='early')assert.equal(observation.deadlineBlock,'early');
  if(mode==='manual'||mode==='external')assert.equal(observation.deadlineBlock,'other_signal');
  if(mode==='cancel-failed')assert.equal(observation.deadlineBlock,'body_open');
});

for(const [label,wire] of [
  ['wrong model',partial.replace(envelope.model,'unexpected')],
  ['unknown id',partial.replace('"id":"synthetic",','')],
  ['unknown model',partial.replace('"model":"'+envelope.model+'",','')],
  ['wrong choice',partial.replace('"index":0','"index":1')],
  ['unknown tool',tool.replace('ctf_submit','unbound_tool')],
  ['bad delta',partial.replace('"content":"example"','"content":12')],
  ['partial frame',partial+'data: {'],
  ['premature sentinel',partial+done],
  ['missing terminal invoice',tool+terminal+done],
  ['conflicting counters',tool+terminal+bill+conflict],
] as const)test('T44 finishPair preserves earlier reception faults / '+label,async()=>{
  const {observation,invoice}=await deadlineRun('ok',wire);
  assert.equal(observation.localEnd,undefined);
  assert.ok(observation.deadlineBlock);
  if(label==='bad delta')assert.equal(observation.deadlineBlock,'choice');
  if(label==='partial frame')assert.equal(observation.deadlineBlock,'partial_frame');
  assert.equal(invoice.usage,null);
});

for(const [label,suffix] of [
  ['bad JSON','data: {\n\n'],['truncated','data: {'],['invalid event',data({choices:[null]})],
  ['model mismatch',terminal.replace(envelope.model,'wrong')],['conflict',terminal+bill+conflict],
  ['stream failure',data({error:{type:'failed'}})],['trailing record',done+terminal],
  ['stream limit',' '.repeat(responseLimits.streamBytes)],
] as const)test('T44 finishPair never hides same-read faults / '+label,async()=>{
  const {observation,invoice}=await deadlineRun('ok',tool+suffix,true);
  assert.equal(observation.localEnd,undefined);
  assert.equal(invoice.usage,null);
});

test('T44 finishPair keeps a valid same-read invoice without delivering any tool',async()=>{
  const {observation,invoice}=await deadlineRun('ok',tool+terminal+bill+done,true);
  assert.deepEqual(invoice.usage,expected);
  assert.deepEqual(invoice.reply.content,[]);
  assert.equal(observation.localEnd?.kind,'deadline');
});

// Real Pi decoder, deterministic local transport. Stop between two events in
// the same read. Any demand for another chunk after cancellation is a failure.
async function run(wire: string, after: number, unread = '', route = plan) {
  const observations: Observation[] = [];
  const signal = new AbortController();
  let pulls = 0, cancelled = 0, ticks = 0, bytesAtAbort = 0, eventsAtAbort = 0, hits = 0;
  const adapter = diagnosticAdapter(route, 'synthetic-only', observations, async () => {
    hits++;
    return new Response(new ReadableStream<Uint8Array>({
      pull(controller) {
        if (++pulls !== 1) {
          if (unread && pulls === 2) controller.enqueue(Buffer.from(unread));
          else controller.close();
          return;
        }
        controller.enqueue(Buffer.from(wire));
        if (after) queueMicrotask(function poll() {
          const observed = observations[0]!;
          if ((observed.sseEvents ?? 0) >= after) {
            bytesAtAbort = observed.responseBytes!;
            eventsAtAbort = observed.sseEvents!;
            signal.abort();
          } else if (++ticks < 500) queueMicrotask(poll);
        });
      },
      cancel() { cancelled++; },
    }, { highWaterMark: 0 }), { headers: { 'Content-Type': 'text/event-stream' } });
  });
  const quote = adapter.authorize(route.context, route.preview.capMicros, 'main');
  const result = await adapter.send(route.context, { ...quote, id: 'offline', purpose: 'main',
    job: 'job', epoch: 0, branch: 'branch', index: 0, revision: 'test', upper: route.preview.reserve,
    at: 0, until: 1000, stage: 'permitted', action: 'test', manifest: [] }, signal.signal, () => {});
  assert.equal(hits, 1);
  if (after) {
    assert.equal(eventsAtAbort, after);
    assert.equal(bytesAtAbort, Buffer.byteLength(wire));
    assert.equal(pulls, 1);
    assert.equal(cancelled, 1);
    assert.equal(observations[0]!.fault, 'aborted');
    assert.equal(result.reply.stopReason, 'error');
    assert.deepEqual(result.reply.content, []);
  }
  return result;
}

test('T07 T44 ordinary Pi completion still delivers the verified tool', async () => {
  const normal = await run(tool + terminal + bill + done, 0);
  assert.deepEqual(normal.usage, expected);
  assert.equal(normal.reply.stopReason, 'toolUse');
  assert.equal(normal.reply.content.length, 1);
});

for (const after of [1, 2, 3]) {
  test('T07 T44 complete invoice already in the cancelled read / after event ' + after, async () => {
    const result = await run(tool + terminal + bill + done, after);
    assert.deepEqual(result.usage, expected);
  });
}

test('T07 T44 coalesced conflicting invoice invalidates an earlier receipt even on cancellation', async () => {
  const result = await run(tool + terminal + bill + conflict + done, 3);
  assert.equal(result.usage, null);
});

test('T07 T44 an ordinary empty choices invoice remains valid after cancellation', async () => {
  const result = await run(tool + terminal + data({ ...invoice, choices: [] }) + done, 2);
  assert.deepEqual(result.usage, expected);
});

test('T07 T44 identical coalesced invoices still count once on cancellation', async () => {
  assert.deepEqual((await run(tool + terminal + bill + bill + done, 1)).usage, expected);
});

test('T07 T44 cancelled suffix cannot create an identity or bypass a missing terminal', async () => {
  const anonymous = 'data: ' + JSON.stringify({ choices: [{ index: 0, delta: {}, finish_reason: null }] }) + '\n\n';
  const missing = await run(anonymous + terminal + bill + done, 1);
  assert.equal(missing.confirmed, false);
  assert.equal(missing.usage, null);
  assert.equal((await run(tool + bill + done, 1)).usage, null);
});

test('T07 T44 cancellation cannot skip the record between framing and Pi delivery', async () => {
  for (let offset = 0; offset <= 6; offset++) {
    const seen: number[] = [];
    const controller = new AbortController();
    const response = eventResponse(new Response('data: 1\n\ndata: 2\n\ndata: 3\n\n'),
      controller.signal, {}, value => seen.push(Number(value)), () => {}, () => {});
    const reader = response.body!.getReader();
    await reader.read();
    const pending = reader.read().catch(() => undefined);
    for (let tick = 0; tick < offset; tick++) await Promise.resolve();
    controller.abort();
    await pending;
    await reader.cancel().catch(() => {});
    assert.deepEqual(seen, [1, 2, 3], 'offset ' + offset);
  }
});

for (const [name, suffix] of [
  ['invalid JSON', 'data: {\n\n'], ['event limit', ':'.repeat(responseLimits.eventBytes + 1)],
] as const) {
  test('T07 T44 ' + name + ' leaves a previously known bill intact but blocks new recovery', async () => {
    const body = tool + terminal + bill + suffix;
    assert.deepEqual((await run(body, 3)).usage, expected);
    assert.equal((await run(body, 2)).usage, null);
  });
}

test('T07 T44 cancelled Responses verifies only an identified completion envelope', async () => {
  const other = profile('luna-responses');
  const identity = { id: 'r1', model: other.preview.model };
  const start = data({ type: 'response.created', response: { ...identity, status: 'in_progress' } });
  const end = { ...identity, status: 'completed', output: [], usage: { input_tokens: 35, output_tokens: 9, total_tokens: 44 } };
  const pending = (response: object) => run(start + data({ type: 'response.completed', response }), 1, '', other);
  assert.deepEqual((await pending(end)).usage, expected);
  assert.equal((await pending({ ...end, id: 'r2' })).usage, null);
  assert.equal((await pending({ ...end, status: 'failed' })).usage, null);
});

for (const [name, tail] of [
  ['next read', ''], ['partial', bill.slice(0, -1)], ['after sentinel', done + bill],
  ['bad JSON', 'data: {\n\n' + bill], ['different ID', data({ ...invoice, id: 'another' })],
  ['different model', data({ ...invoice, model: 'another' })], ['conflict', bill + conflict],
  ['conflict after sentinel', bill + done + conflict], ['provider failure', data({ error: true }) + bill],
  ['partial suffix', bill + conflict.slice(0, -1)], ['business action after bill', bill + tool],
  ['late business action', tool + bill], ['malformed choices', data({ ...invoice, choices: [false] })],
  ['invalid count', data({ ...invoice, usage: { ...counters, total_tokens: 45 } })],
  ['empty count despite tool', data({ ...invoice, usage: { prompt_tokens: 35, completion_tokens: 0, total_tokens: 35 } })],
  ['oversize record', ':'.repeat(responseLimits.eventBytes + 1) + '\n\n' + bill],
  ['oversize chunk', bill + ' '.repeat(responseLimits.streamBytes)],
] as const) {
  test('T07 T44 cancellation cannot establish usage from ' + name, async () => {
    const result = await run(tool + terminal + tail, 1, bill + done);
    assert.equal(result.usage, null);
  });
}
