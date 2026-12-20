import assert from 'node:assert/strict';
import { test } from 'node:test';
import { errorBody, eventResponse, responseLimits } from '../src/provider/sse.js';
import { firstResponseFault, retryAfterSeconds, streamReason } from '../src/provider/protocol.js';

test('T44 the first stream failure exposes only checked diagnostic fields',()=>{
  const fields={purpose:'management',fault:'provider_error',status:200,sseEvents:2,responseBytes:109};
  const full={...fields,tools:['do-not-release'],error:'do-not-release',frame:{extra:'do-not-release'}};
  assert.deepEqual(firstResponseFault({observations:[{},full,{fault:'network',purpose:'main'}]}),fields);
  assert.equal(firstResponseFault({observations:[{purpose:'main',status:200}]}),undefined);
  for(const invalid of [{status:999},{status:'200'},{purpose:'private'},{fault:'do-not-release'},
    {sseEvents:-1},{responseBytes:'unknown'},{responseBytes:Infinity}]){
    assert.equal(firstResponseFault({observations:[{...full,...invalid}]}),undefined);
  }
  const issue={source:'response.failed',reason:'upstream_error',event:2,doneCalls:0,partialTool:true,usage:'missing'};
  const readIssue=(data:object)=>firstResponseFault({observations:[{...fields,streamError:{...issue,...data}}]});
  assert.deepEqual(readIssue({message:'private',token:'secret'}),{...fields,streamError:issue});
  for(const data of [{source:'private'},{event:3},{reason:'message'},{doneCalls:2},{partialTool:'yes'},{usage:'free'}])
    assert.deepEqual(readIssue(data),fields);
});

test('T44 unrecognized error text never becomes a diagnosis or a trace field',()=>{
  assert.equal(streamReason({code:'other',type:'rate_limit_error',message:'confidential'}),'rate_limit_error');
  assert.equal(streamReason({code:'context_length_exceeded',type:'invalid_request_error'}),'context_length_exceeded');
  assert.equal(streamReason({message:'Selected model is at capacity. Please try later.'}),'model_capacity_exceeded');
  for(const other of [null,'secret',{code:'other',type:'error',message:'secret'},{message:'server_error'},
    {code:{foo:'error'},message:'This contains selected model is at capacity.'}])assert.equal(streamReason(other),'unknown');
});

const { eventBytes, streamBytes } = responseLimits;
function read(body: string) {
  const meter: { limit?: 'stream' | 'event' | 'body'; sseEvents?: number } = {};
  let fault = '', complete = false;
  const response = eventResponse(new Response(body), new AbortController().signal, meter,
    () => {}, () => { complete = true; }, value => { fault = value; });
  return response.text().then(() => ({ meter, complete, fault }), () => ({ meter, complete, fault }));
}

test('T44 event boundary counts normalized bytes including field newline', async () => {
  const event = 'data: {}' + ' '.repeat(eventBytes - 9);
  for (const end of ['\r', '\n', '\r\n']) {
    const ok = await read(event + end + end + 'data: [DONE]');
    assert.ok(ok.complete && !ok.fault && ok.meter.sseEvents === 2);
    const over = await read(event + ' ' + end + end);
    assert.deepEqual([over.complete, over.fault, over.meter.limit], [false, 'response_limit', 'event']);
  }
});

test('T44 stream limit counts raw bytes including comments and separators', async () => {
  const block = ':' + ' '.repeat(eventBytes - 3) + '\n\n';
  const end = 'data: [DONE]\n\n';
  const body = block.repeat(streamBytes / eventBytes - 1) + block.slice(end.length).replace(/^ /, ':') + end;
  assert.equal(body.length, streamBytes);
  assert.ok((await read(body)).complete);
  const over = await read(body + '\n');
  assert.deepEqual([over.complete, over.fault, over.meter.limit], [false, 'response_limit', 'stream']);
});

test('T44 non-stream diagnostics remain bounded independently of SSE', async () => {
  const signal = new AbortController().signal;
  const meter: { limit?: 'stream' | 'event' | 'body' } = {};
  assert.equal((await errorBody(new Response('x'.repeat(eventBytes)), signal, meter)).length, eventBytes);
  await assert.rejects(errorBody(new Response('x'.repeat(eventBytes + 1)), signal, meter), /response_limit/);
  assert.equal(meter.limit, 'body');
});

test('T44 retry delay is numeric, redacted and advisory',()=>{
  const at=Date.parse('Fri, 15 Jan 2027 10:33:05 GMT');
  assert.equal(retryAfterSeconds(new Date(at+2000).toUTCString(),at+120),2);
  assert.equal(retryAfterSeconds(new Date(at-1000).toUTCString(),at),0);
  assert.equal(retryAfterSeconds('000020'),20);
  for(const h of [null,'','-1','private','5.0','+10','1e+3','9007199254740992'])assert.equal(retryAfterSeconds(h),undefined);
  for(const retryAfterSec of [0,1,-1,'private',2.5,NaN,Infinity]){
    const fault=firstResponseFault({observations:[{purpose:'main',fault:'rate_limited',status:429,retryAfterSec}]});
    assert.equal(fault?.retryAfterSec,retryAfterSec===0||retryAfterSec===1?retryAfterSec:undefined);
    assert.equal(fault?.status,429);
  }
});
