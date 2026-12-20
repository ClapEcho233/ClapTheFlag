import { readPlainObject } from '../material.js';
import { providerTeam, type ExperimentLimits, type ProviderTeam, type Route } from '../provider/plan.js';
import { integer } from '../runtime/policy.js';
import { templates, type Template } from './cases.js';

const switches=['pages','management','planning','independent','shareFacts','inheritWork','showResumption'] as const;
type Change={option:typeof switches[number];value:boolean}|{option:'solvers'|'maxBranches'|'cleanRoomRetries'|'maxCpuSeconds'|'maxMemoryBytes'|'totalCpuSeconds';value:number};
export type Recipe={
  route:Route;templates:Template[];seed:number;repeats:number;
  capMicros:number;totalMicros:number;maxSubmissions:number;maxDurationSec:number;maxRounds?:number;expires:number;
  base:ProviderTeam;change?:Change;allowCompaction?:boolean;minIntervalMs?:number;
};
export type Arm='A'|'B';

// The absent profile does not register team tools, subscriptions or prompts.
// Validate every other field even when a control arm disables the final switch.
function checked(value:ProviderTeam) {
  return providerTeam(value);
}
export function recipe(input:Recipe) {
  readPlainObject(input,['route','templates','seed','repeats','capMicros','totalMicros','maxSubmissions',
    'maxDurationSec','expires','base',...['maxRounds','change','allowCompaction','minIntervalMs'].filter(k=>Object.hasOwn(input,k))]);
  if (!['raccoon','flash','sol','luna','luna-responses'].includes(input.route) || !Array.isArray(input.templates) ||
      !input.templates.length || new Set(input.templates).size!==input.templates.length ||
      ![...input.templates].every(k=>templates.includes(k))) throw new Error('Invalid template selection');
  const base=checked(input.base);
  const r:Recipe={route:input.route,templates:[...input.templates],seed:integer(input.seed),repeats:integer(input.repeats,1),
    capMicros:integer(input.capMicros,1),totalMicros:integer(input.totalMicros,1),maxSubmissions:integer(input.maxSubmissions,1),
    maxDurationSec:integer(input.maxDurationSec,1),expires:integer(input.expires,1),base,
    ...(Object.hasOwn(input,'minIntervalMs') && {minIntervalMs:integer(input.minIntervalMs,1)}),
    ...(Object.hasOwn(input,'maxRounds') && {maxRounds:integer(input.maxRounds,1)})};
  if (Object.hasOwn(input,'allowCompaction')) {
    if (typeof input.allowCompaction !== 'boolean') throw new Error('Invalid compression grant');
    r.allowCompaction=input.allowCompaction;
  }
  integer(r.maxDurationSec*1000,1);
  let other:ProviderTeam|undefined;
  if (Object.hasOwn(input,'change')) {
    readPlainObject(input.change,['option','value']);
    const c=input.change!;
    const {option,value}=c;
    if (option==='cleanRoomRetries') {
      if(integer(value)===base.cleanRoomRetries) throw new Error('Identical arms');
      other=checked({...base,cleanRoomRetries:value});
    } else if (option==='maxCpuSeconds' || option==='maxMemoryBytes' || option==='totalCpuSeconds') {
      const {compute}=base.options;
      if(!compute || integer(value,1)===compute[option])throw new Error('Expected distinct resource ceilings');
      other=checked({...base,options:{...base.options,compute:{...compute,[option]:value}}});
    } else {
      if (option==='maxBranches' || option==='solvers') {
        integer(value,1);
        if (option==='solvers' && base.options.solvers!==1) throw new Error('Serial control required');
      } else if (!switches.some(x=>x===option) || typeof value!=='boolean') throw new Error('Unsupported contrast');
      if ((base.options[option]??false)===value) throw new Error('Identical arms');
      other=checked({...base,options:{...base.options,[option]:value}});
    }
    r.change=structuredClone(c);
  }
  if (base.options.solvers!==1) throw new Error('Start with a serial control');
  const count=integer(r.templates.length*r.repeats*(other?2:1),1);
  if (r.totalMicros!==integer(count*r.capMicros,1)) throw new Error('Total must equal all frozen per-trial caps');
  const arms=([base,...(other?[other]:[])]).map((v,i)=>{
    const limits:ExperimentLimits={maxDurationSec:r.maxDurationSec,...(r.maxRounds && {maxRounds:r.maxRounds}),
      cleanRoomRetries:v.cleanRoomRetries,totalMicros:r.totalMicros,...(r.allowCompaction && {allowCompaction:true})};
    const team=v.options.management?v:undefined;
    if (r.minIntervalMs && team && team.options.requests!==1) throw new Error('Pacing requires a serial plan');
    return {arm:(i?'B':'A') as Arm,limits,team};
  });
  return {recipe:r,arms,count};
}
export function* schedule(input:Recipe) {
  const {recipe:r,arms}=recipe(input);
  let pair=0,ordinal=0;
  for(let repeat=0;repeat<r.repeats;repeat++)for(const template of r.templates){
    // Alternate order deterministically. A parallel test always follows the
    // serial observation for the same input.
    const reverse=r.change?.option!=='solvers' && (pair+r.seed)%2===1;
    for(const arm of reverse?arms.slice().reverse():arms)yield {template,repeat,pair,ordinal:ordinal++,...arm};
    pair++;
  }
}
export type Slot=ReturnType<typeof schedule> extends Generator<infer T>?T:never;
