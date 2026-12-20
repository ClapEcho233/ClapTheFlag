import { test } from 'node:test';
import { once } from 'node:events';
import { createServer } from 'node:http';
import assert from 'node:assert/strict';
import { diagnosticAdapter, type Observation } from '../src/provider/adapter.js';
import { profile } from '../src/provider/plan.js';
import { Refusal } from '../src/runtime/calls.js';

// A real local fetch reader, a simulated response and no forwarded headers.
test('T44 finishPair recognizes an interrupted client body on the local HTTP transport',async t=>{
  const plan=profile('raccoon');
  const route={...plan,preview:{...plan.preview,experiment:{
    ordinal:0,network:false,template:'fixture',repeat:0,arm:'A',finishPair:true as const,
    maxDurationSec:10,totalMicros:500000,cleanRoomRetries:0}}};
  const observations:Observation[]=[];
  const server=createServer((_,res)=>{
    res.writeHead(200,{'Content-Type':'text/event-stream'});
    const delta={role:'assistant',content:'synthetic'};
    res.write('data: '+JSON.stringify({model:plan.preview.model,id:'synthetic',choices:[{index:0,delta,finish_reason:null}]})+'\n\n');
  });
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  t.after(()=>{server.closeAllConnections();server.close();});
  const address=server.address();
  assert.ok(address && typeof address==='object');
  const url='http://127.0.0.1:'+address.port;
  const controller=new AbortController(), deadline=new Refusal('deadline');
  const adapter=diagnosticAdapter(route,'synthetic-only',observations,async(_,init)=>{
    return fetch(url,{signal:init!.signal!});
  });
  const quote=adapter.authorize(route.context,route.preview.capMicros,'main');
  const now=Date.now();
  const tick=setInterval(()=>{
    if(observations[0]?.sseEvents)controller.abort(deadline);
  },5);
  const guard=setTimeout(()=>controller.abort(new Refusal('aborted')),5000);
  t.after(()=>{clearTimeout(guard);clearInterval(tick);});
  const invoice=await adapter.send(route.context,{...quote,id:'local-request',purpose:'main',
    job:'job',epoch:0,branch:'branch',index:0,revision:'test',upper:route.preview.reserve,
    at:now-1000,until:now,stage:'permitted',action:'test',manifest:[]},
    controller.signal,()=>{},undefined,()=>controller.signal.reason===deadline);
  const observation=observations[0]!;
  assert.equal(observation.fault,'aborted');
  assert.equal(invoice.usage,null);
  assert.equal(observation.localEnd?.kind,'deadline');
  assert.equal(observation.localEnd?.requestId,'local-request');
});
