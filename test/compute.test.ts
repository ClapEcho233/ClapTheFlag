import {test} from 'node:test';
import assert from 'node:assert/strict';
import {fitOutputs} from '../src/provider/output.js';
import {measure} from '../src/provider/plan.js';
import {presentedCompute,type WorkReceipt} from '../src/runtime/work.js';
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

test('T07 T42 compactReceipts leaves a complete result at the byte limit when minimum paging cannot',()=>{
  const record=finish(allocation(plan,[],{},1),{...reading,cpuMicros:30000},2);
  assert.equal(record.stage,'settled');
  const budget=computeSummary(plan,[record]);
  const receipt:WorkReceipt={compute:{record,budget},exit:0,reason:null,output:'ok',summary:{publication:'unchanged'}};
  const saved=structuredClone(receipt);
  const {stage,effective,reading:usage}=record;
  const {remainingCpuMicros,availableCpuSeconds,availableMemoryBytes}=budget;
  const expected={record:{stage,effective,reading:usage},budget:{remainingCpuMicros,availableCpuSeconds,availableMemoryBytes}};
  const batch=(compute:unknown)=>Array.from({length:20},(_,i)=>({content:JSON.stringify({
      traceId:'synthetic-'+i,version:1,field:'result',exit:0,reason:null,result:receipt.output,compute})}));
  const ceiling=measure(batch(expected));
  const full=batch(presentedCompute(receipt,false));
  fitOutputs(full,Infinity,false,true,true);
  assert.ok(measure(full)>ceiling);
  const small=batch(presentedCompute(receipt,true));
  assert.equal(measure(small),ceiling);
  assert.deepEqual(small,batch(expected));
  assert.deepEqual(fitOutputs(small,1),[]);
  assert.ok(measure(small)>ceiling-1);
  assert.deepEqual(receipt,saved);
});

test('T07 T25 compactReceipts preserves exceptions, unresolved usage, publication errors and every disabled reply',()=>{
  const hold=allocation(plan,[],{},1);
  const record=finish(hold,{...reading,cpuMicros:100},2);
  assert.equal(record.stage,'settled');
  const budget=computeSummary(plan,[record]);
  const base:WorkReceipt={compute:{record,budget},exit:0,reason:null,output:'data',summary:{publication:'staged'}};
  assert.deepEqual(presentedCompute(base,false),base.compute);
  assert.notDeepEqual(presentedCompute(base,true),base.compute);
  const unchanged=(item:WorkReceipt)=>assert.equal(presentedCompute(item,true),item.compute);
  for(const reason of ['history_limit','storage_error'])unchanged({...base,summary:{publication:'not_committed',reason}});
  for(const reason of ['output_limit','memory_limit','cancelled','timeout'])unchanged({...base,reason});
  unchanged({...base,exit:1});
  unchanged({...base,compute:{record:hold,budget}});
  unchanged({...base,compute:{record:allocation(plan,[hold],{},2),budget}});
  unchanged({...base,compute:{record,budget:undefined}});
  unchanged({...base,compute:{record,budget:computeSummary(plan,[hold])}});
  for(const patch of [{exit:1},{reason:'timeout'},{cpuMicros:record.effective.cpuSeconds*1e6+1},{peakBytes:record.effective.memoryBytes+1}]){
    unchanged({...base,compute:{record:finish(hold,{...record.reading,...patch},2),budget}});
  }
});
