import { writeSync } from 'node:fs';
import { Ledger } from '../src/runtime/ledger.js';
import { Evaluation } from '../src/evaluation.js';
import { previewCheck } from '../src/provider/plan.js';
import { simulateCheck } from '../src/provider/check.js';

const [root,stage]=process.argv.slice(2);
if (!root || !stage) throw new Error('Missing crash fixture');
const practice={root,directory:'fixture',capMicros:500000};
const p=await previewCheck('flash',practice);
function crash():never {
  writeSync(1,p.approval);
  process.kill(process.pid,'SIGKILL');
  throw new Error('Crash fixture survived');
}
if(stage==='preparation') {
  Ledger.prototype.open=crash;
} else if (stage==='settled') {
  const settle=Ledger.prototype.settle;
  Ledger.prototype.settle=function(...args){settle.apply(this,args);crash();};
} else if (stage==='releasing') {
  const cleanup=Evaluation.prototype.cleanup;
  Evaluation.prototype.cleanup=function(...args){cleanup.apply(this,args);crash();};
}
await simulateCheck(root,'flash',p.approval,new AbortController().signal,async()=>{
  if(stage==='unknown')crash();
  const data=[
    {choices:[{index:0,delta:{role:'assistant',content:'finished'},finish_reason:null}]},
    {choices:[{index:0,delta:{},finish_reason:'stop'}]},
    {choices:[],usage:{prompt_tokens:82,completion_tokens:13,total_tokens:95,prompt_cache_hit_tokens:20}},
  ];
  return new Response(data.map(part=>'data: '+JSON.stringify({model:p.model,id:'test',...part})+'\n\n').join('')+
    'data: [DONE]\n\n',{headers:{'Content-Type':'text/event-stream'}});
},practice);
