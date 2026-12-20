import {readPlainObject} from '../material.js';
import {integer} from './policy.js';
import {workLimits} from './work-policy.js';

export type Resources={cpuSeconds:number;memoryBytes:number};
export type ComputePlan=Resources & {maxCpuSeconds:number;maxMemoryBytes:number;totalCpuSeconds:number};
export type Reading={cpuMicros:number;peakBytes:number;exit:number;reason:string|null};
type Reservation={at:number;requested:Partial<Resources>};
export type ComputeRecord=Reservation & (
  {stage:'rejected';reason:'compute_busy'|'cpu_exhausted'|'resource_limit'} |
  {stage:'held';effective:Resources;startedAt?:number} |
  {stage:'cancelled_before_start';effective:Resources;finished:number} |
  {stage:'settled';effective:Resources;startedAt?:number;reading:Reading;finished:number}
);

export function computePlan(input:ComputePlan) {
  const fields=readPlainObject(input,['cpuSeconds','memoryBytes','maxCpuSeconds','maxMemoryBytes','totalCpuSeconds']);
  for(const n of fields.values())integer(n,1);
  integer(input.totalCpuSeconds*1e6,1);
  if(input.maxCpuSeconds>workLimits.cpuSeconds || input.maxMemoryBytes>workLimits.memoryMiB*(1<<20) ||
      input.cpuSeconds>input.maxCpuSeconds || input.memoryBytes>input.maxMemoryBytes ||
      input.cpuSeconds>input.totalCpuSeconds)throw new Error('Invalid execution limits');
  return Object.freeze({...input});
}

export function computeSummary(plan:ComputePlan,records:ComputeRecord[]) {
  let heldCpuSeconds=0,heldMemoryBytes=0,usedCpuMicros=0,peakBytes=0,rejected=0,active=0,running=0,cancelledBeforeStart=0,settled=0;
  for (const r of records) {
    if (r.stage==='rejected')rejected++;
    if (r.stage==='cancelled_before_start')cancelledBeforeStart++;
    if (r.stage==='held'){
      active++;
      if(r.startedAt!==undefined)running++;
      heldCpuSeconds+=r.effective.cpuSeconds;
      heldMemoryBytes+=r.effective.memoryBytes;
    }
    if (r.stage==='settled'){
      settled++;
      usedCpuMicros=integer(usedCpuMicros+r.reading.cpuMicros);
      peakBytes=Math.max(peakBytes,r.reading.peakBytes);
    }
  }
  const remainingCpuMicros=Math.max(0,(plan.totalCpuSeconds-heldCpuSeconds)*1e6-usedCpuMicros);
  return {plan,active,running,cancelledBeforeStart,settled,rejected,heldCpuSeconds,heldMemoryBytes,usedCpuMicros,peakBytes,remainingCpuMicros,
    availableCpuSeconds:active?0:Math.min(plan.maxCpuSeconds,Math.floor(remainingCpuMicros/1e6)),
    availableMemoryBytes:active?0:plan.maxMemoryBytes,simultaneous:1,
    method:'RUSAGE_CHILDREN',memoryControl:process.platform==='darwin'?'sampled RSS':'RLIMIT_AS'};
}

export function allocation(plan:ComputePlan,records:ComputeRecord[],value:unknown,at:number):ComputeRecord {
  const fields=readPlainObject(value,['cpuSeconds','memoryBytes'].filter(k=>Object.hasOwn(value as object,k)));
  for (const n of fields.values())integer(n,1);
  const requested=Object.fromEntries(fields) as Partial<Resources>;
  const cpuSeconds=requested.cpuSeconds??plan.cpuSeconds,memoryBytes=requested.memoryBytes??plan.memoryBytes;
  const budget=computeSummary(plan,records);
  const reason=cpuSeconds>plan.maxCpuSeconds || memoryBytes>plan.maxMemoryBytes?'resource_limit':
    budget.active?'compute_busy':cpuSeconds>budget.availableCpuSeconds?'cpu_exhausted':null;
  return reason?{at,requested,stage:'rejected',reason}:
    {at,requested,stage:'held',effective:{cpuSeconds,memoryBytes}};
}

export function finish(record:ComputeRecord,reading:Reading,finished:number):ComputeRecord {
  if(record.stage!=='held')throw new Error('Missing reservation');
  readPlainObject(reading,['cpuMicros','peakBytes','exit','reason']);
  integer(reading.cpuMicros);
  integer(reading.peakBytes);
  integer(finished,record.startedAt??record.at);
  if(integer(reading.exit,-128)>255 || ![null,'timeout','memory_limit','output_limit','cancelled'].includes(reading.reason))
    throw new Error('Invalid supervisor receipt');
  return {...record,stage:'settled',reading:{...reading},finished};
}
