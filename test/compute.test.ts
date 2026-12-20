import {test} from 'node:test';
import assert from 'node:assert/strict';
import {allocation,computePlan,computeSummary,finish} from '../src/runtime/compute.js';

const plan=computePlan({cpuSeconds:1,memoryBytes:32<<20,maxCpuSeconds:2,maxMemoryBytes:64<<20,totalCpuSeconds:3});
const reading={cpuMicros:1000100,peakBytes:28<<20,exit:0,reason:null};

test('C10 reserves simultaneous occupancy and accounts measured CPU, peak memory and rejected requests separately',()=>{
  const hold=allocation(plan,[],{},1);
  const busy=allocation(plan,[hold],{cpuSeconds:1},2);
  assert.equal(busy.stage==='rejected' && busy.reason,'compute_busy');
  assert.equal(computeSummary(plan,[hold,busy]).heldMemoryBytes,32<<20);
  const interrupted=finish(hold,{...reading,reason:'cancelled',exit:-9},3);
  const excess=allocation(plan,[interrupted],{cpuSeconds:2},4);
  assert.equal(excess.stage==='rejected' && excess.reason,'cpu_exhausted');
  const next=allocation(plan,[interrupted],{memoryBytes:48<<20},5);
  assert.equal(next.stage==='held' && next.effective.memoryBytes,48<<20);
  const used=finish(next,{...reading,peakBytes:30<<20},6);
  const summary=computeSummary(plan,[interrupted,busy,excess,used]);
  assert.equal(summary.peakBytes,30<<20);
  assert.equal(summary.usedCpuMicros,2000200);
  assert.equal(summary.heldCpuSeconds,0);
  assert.equal(summary.remainingCpuMicros,999800);
  assert.equal(summary.availableCpuSeconds,0);
  assert.equal(summary.rejected,2);
  assert.throws(()=>finish(interrupted,reading,6));
});
test('C10 malformed readings never release reservations or expand platform limits',()=>{
  const held=allocation(plan,[],{cpuSeconds:2},3);
  for(const patch of [{exit:-129},{cpuMicros:-1},{peakBytes:1.5},{reason:'invalid'},{extra:1}])
    assert.throws(()=>finish(held,{...reading,...patch},4));
  assert.throws(()=>finish(held,reading,2));
  for(const shape of [{cpuSeconds:true},{memoryBytes:0},null,{extra:true}])
    assert.throws(()=>allocation(plan,[],shape,1));
  for(const shape of [{cpuSeconds:3},{memoryBytes:(64<<20)+1}]){
    const entry=allocation(plan,[],shape,1);
    assert.equal(entry.stage==='rejected' && entry.reason,'resource_limit');
  }
});
