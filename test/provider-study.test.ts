import {statusMessage} from '../src/provider/study.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fauxAssistantMessage } from '@earendil-works/pi-ai';
import { progress } from '../src/provider/study.js';
import { DirectHistory } from '../src/provider/visibility.js';
import { Calls } from '../src/runtime/calls.js';
import { lab, packet, scope } from './runtime-lab.js';
import { observationRanges, regionBytes } from '../src/evidence/regions.js';

test('P0 shared status subtracts in-flight and unknown usage, reconciles without another request',async t=>{
  const plan=scope();
  plan.estimateCurrency='USD';
  plan.limits.global.micros=10000;
  const {book,binding,clock}=lab(t,plan);
  const read=()=>progress(book,plan.job,'pending',clock.now);
  let reserved=0;
  const calls=new Calls(book,binding,({request})=>{
    reserved=request.upper.micros;
    assert.equal(read().availableMicros,10000-reserved);
    return {reply:fauxAssistantMessage('done'),usage:null};
  });
  await calls.call(packet('review'));
  const [attempt]=book.attempts(plan.job);
  assert.equal(attempt?.stage,'pending_reconciliation');
  assert.equal(read().availableMicros,10000-reserved);
  book.settle(plan.job,attempt!.id,{input:10,output:1,cacheRead:0,cacheWrite:0});
  assert.equal(read().availableMicros,9989);
  clock.now=plan.solveAt;
  assert.equal(read().secondsLeft,0);
  assert.equal(book.attempts(plan.job).length,1);
});

test('P1 only a byte-identical visible span of the correct version counts; paging and reset',()=>{
  const view=new DirectHistory('prompt');
  const ref={traceId:'a',version:1,field:'result' as const};
  const hit={...ref,start:0,end:3,quote:'甲'};
  assert.ok(!view.covers(hit,false));
  view.add('run_command',{command:'wc'},{output:JSON.stringify({...ref,partial:true,
    head:{start:0,text:'甲'},tail:{start:99,text:'乙'}})});
  assert.ok(view.covers(hit,false));
  assert.ok(!view.covers({...hit,version:2},false));
  assert.ok(!view.covers({...hit,quote:'乙'},false));
  assert.ok(!view.covers({...hit,start:3,end:6},false));
  assert.ok(view.covers({...hit,quote:'乙',start:99,end:102},false));
  assert.ok(!view.covers({...hit,field:'arguments'},false));
  view.reset();
  assert.ok(!view.covers(hit,false));
  view.add('read_trace',{}, {content:JSON.stringify({...ref,text:'甲',start:0,status:'ok'})});
  assert.ok(view.covers(hit,false));
});

test('P1 regional citation bounds include exact boundary and UTF-8 under pressure',()=>{
  for (const n of [regionBytes-1,regionBytes,regionBytes+1,65536]) {
    const text='起\n'+'.'.repeat(n-7)+'终';
    const spans=observationRanges(text,false,true);
    assert.equal(spans.length,n<=regionBytes?1:3);
    assert.ok(spans.reduce((a,c)=>a+c.end-c.start,0)<=regionBytes);
    assert.equal(spans.at(-1)?.end,n);
  }
  assert.deepEqual(observationRanges('x'.repeat(59000),false,true), []);
  assert.deepEqual(observationRanges('plain\r\n',false,true),observationRanges('plain\r\n',false,false));
});

test('TOK solver balance is an integer token allowance',()=>{
  for(const currency of ['TOK','CNY','USD'] as const){
    const msg=statusMessage({currency,availableMicros:6721,secondsLeft:900,cleanRoomsLeft:1,verdict:'unsubmitted'});
    const data=JSON.parse(msg.content);
    assert.equal(data.solverStatus.availableMicros,6721);
    assert.equal(data.meaning.includes('整数 token'),currency==='TOK');
    assert.equal(data.meaning.includes('百万分之一'),currency!=='TOK');
  }
});
