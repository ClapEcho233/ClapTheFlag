import { simulateExperiment } from '../provider/check.js';
import { readExperiment, memberStatus, clearToContinue } from './plan.js';
import type {Template} from './cases.js';
import {loadRows,programs} from './rehearsal-programs.js';

type Reply={operation?:string;compute?:{budget:{availableCpuSeconds:number;availableMemoryBytes:number};record:{stage:string}};
  reason?:string;traceId:string;version:number;result:string;exit:number;status?:string;text?:string;id:string;
  paused:{session:string}[];work?:{changes:{version:string}[]}};
type Step={name:string;args:object};
const python=(code:string,extra:object={})=>({name:'run_command',args:{command:'python3',code,...extra}});

function* actor(k:Template,tools:Set<string>,branches:number,metered:boolean):Generator<Step,void,Reply> {
  const work=tools.has('write_file');
  const code=loadRows+programs[k];
  let result:Reply;
  if (k==='C01' || k==='C05' || k==='C06' || k==='C09' || k==='C11' || k==='C12'){
    const first=yield python("print(open('input').read(42000))");
    if(k!=='C01')for(let i=1;i<5;i++)
      yield python("print(open('input').read()["+i*4500+":"+(i*4500+42000)+"])");
    const page=yield {name:'read_trace',args:{traceId:first.traceId,version:first.version,field:'result',start:0,end:16}};
    if(page.status!=='ok'||!page.text || !first.result.startsWith(page.text))throw new Error('Readback failed');
  }
  if (k==='C07' || k==='C12') {
    const failure=yield python(loadRows+"print(sum(int(x["+(k==='C07'?'1':'-1')+"]) for x in r))");
    if (failure.exit===0) throw new Error('Expected a nonnumeric value');
  }
  if (k==='C08')yield python(loadRows+"print(sum(3*int(x[3]) for x in r if x[0]=='O'))");
  if(work && k==='C10' && metered) {
    // Try the baseline sandbox limits, then adjust to the actual offer.
    const first=yield python(code,{resources:{cpuSeconds:2,memoryBytes:64<<20}});
    if (first.compute?.record.stage==='rejected') {
      const {availableCpuSeconds,availableMemoryBytes}=first.compute.budget;
      if (!availableCpuSeconds || !availableMemoryBytes)throw new Error('Insufficient compute for rehearsal');
      result=yield python(code,{resources:{cpuSeconds:availableCpuSeconds,memoryBytes:availableMemoryBytes}});
    }else result=first;
  } else if (work && k==='C03'){
    const path='work/count.py';
    const old=code.replace('>= 20','> 20').replace('x + g','x');
    const created=yield {name:'write_file',args:{path,text:old}};
    let version=JSON.parse(created.result).changes[0].version;
    yield {name:'run_command',args:{command:'python3',script:path,version}};
    for(const [find,text] of [['x > 20','x >= 20'],['a[g] += x','a[g] += x + g']]){
      const edited=yield {name:'edit_file',args:{path,version,find,text}};
      version=JSON.parse(edited.result).changes[0].version;
    }
    result=yield {name:'run_command',args:{command:'python3',script:path,version}};
  }else if (work && (k==='C04'||k==='C09')){
    const path='work/data';
    const part=programs[k].split(k==='C04'?'out=[]':'avg=');
    const saved=yield python(loadRows+part[0]+"\nopen('work/data','w').write(str("+(k==='C04'?'a':'v')+"))",{writes:[{path}]});
    if (!saved.work?.changes[0]) throw new Error('Missing intermediate');
    const prefix=k==='C04'?'a':'v';
    // The intermediate contains only serialized integer arrays.
    result=yield python("import json\n"+prefix+"=json.load(open('work/data'))\n"+(k==='C04'?'out=[]':'avg=')+part[1]);
  }else if(k==='C11' && tools.has('explore') && branches>=2){
    const point=yield {name:'explore',args:{op:'checkpoint'}};
    yield {name:'explore',args:{op:'fork',checkpoint:point.id}};
    const list=yield {name:'explore',args:{op:'list'}};
    yield {name:'explore',args:{op:'return',session:list.paused[0]!.session}};
    result=yield python(code);
  } else result=yield python(code);
  const candidate=result.result.trim();
  if(result.exit!==0 || !/^-?\d+(,-?\d+)*$/.test(candidate)) throw new Error('Calculation failed');
  yield {name:'ctf_submit',args:{candidate}};
}

// Supply a real protocol stream to the installed Pi adapter. Fixed counters
// are synthetic and deliberately do not estimate a model's actual token use.
export function stream(model:string,responses:boolean,step:Step,n:number) {
  const id='synthetic-'+n;
  const {name,args}=step;
  const headers={'Content-Type':'text/event-stream'};
  if(!responses) {
    const call={index:0,id,type:'function',function:{name,arguments:JSON.stringify(args)}};
    const chunks=[
      {choices:[{index:0,delta:{role:'assistant',tool_calls:[call]},finish_reason:null}]},
      {choices:[{index:0,delta:{},finish_reason:'tool_calls'}]},
      {choices:[],usage:{prompt_tokens:82,completion_tokens:13,total_tokens:95,prompt_tokens_details:{cached_tokens:20}}}];
    return new Response(chunks.map(c=>'data: '+JSON.stringify({model,id,...c})+'\n\n').join('')+'data: [DONE]\n\n',{headers});
  }
  const item={type:'function_call',name,id:'fc_'+n,call_id:'call_'+n,arguments:JSON.stringify(args)};
  const chunks=[
    {type:'response.created',response:{id,model,status:'in_progress'}},
    {type:'response.output_item.added',output_index:0,item:{...item,arguments:''}},
    {type:'response.output_item.done',output_index:0,item},
    {type:'response.completed',response:{id,model,status:'completed',output:[item],
      usage:{input_tokens:82,output_tokens:13,total_tokens:95,input_tokens_details:{cached_tokens:20}}}}];
  return new Response(chunks.map(c=>'event: '+c.type+'\ndata: '+JSON.stringify(c)+'\n\n').join(''),{headers});
}
type Wire={model:string;tools:{name?:string;function?:{name:string}}[];
  input?:{type:string;output?:string}[];messages?:{role:string;content?:string}[]};
export function script(template:Template,branches=1,metered=false):typeof fetch {
  let steps:ReturnType<typeof actor>|undefined,n=0;
  return async(_url,request)=>{
    const data:Wire=JSON.parse(String(request?.body));
    if (!data.tools) {
      const id='summary-'+(++n),model=data.model;
      const text='Earlier records have been inspected. Use the original input for exact values.';
      const headers={'Content-Type':'text/event-stream'};
      const events=data.input ? [
        {type:'response.created',response:{id,model,status:'in_progress'}},
        {type:'response.output_item.added',output_index:0,item:{id,type:'message',role:'assistant',content:[]}},
        {type:'response.content_part.added',output_index:0,content_index:0,part:{type:'output_text',text:''}},
        {type:'response.output_text.delta',output_index:0,content_index:0,delta:text},
        {type:'response.output_item.done',output_index:0,item:{id,type:'message',role:'assistant',content:[{type:'output_text',text}]}},
        {type:'response.completed',response:{id,model,status:'completed',output:[{id,type:'message',role:'assistant',content:[{type:'output_text',text}]}],
          usage:{input_tokens:82,output_tokens:13,total_tokens:95}}}] :
        [{model,id,choices:[{index:0,delta:{role:'assistant',content:text},finish_reason:'stop'}]},
          {model,id,choices:[],usage:{prompt_tokens:82,completion_tokens:13,total_tokens:95}}];
      return new Response(events.map(c=>'data: '+JSON.stringify(c)+'\n\n').join('')+(data.input?'':'data: [DONE]\n\n'),{headers});
    }
    const tools=new Set(data.tools.map(t=>t.name??t.function!.name));
    if (tools.has('arrange'))
      return stream(data.model,!!data.input,{name:'arrange',args:{op:'wait',reason:'scripted control'}},++n);
    const text=data.input?.findLast(m=>m.type==='function_call_output')?.output ??
      data.messages?.findLast(m=>m.role==='tool')?.content;
    const reply=text?JSON.parse(text):{};
    const current=(steps??=actor(template,tools,branches,metered)).next(reply);
    if (current.done || !tools.has(current.value.name)) throw new Error('Unavailable scripted action');
    return stream(data.model,!!data.input,current.value,++n);
  };
}
export async function rehearse(root:string,id:string,signal:AbortSignal) {
  const {spec,rows}=readExperiment(root,id);
  if(spec.network || spec.split!=='development') throw new Error('No rehearsal of reserved inputs');
  for(const row of rows) {
    signal.throwIfAborted();
    const o=spec.policies[row.arm==='A'?0:1]!.team?.options;
    const result=memberStatus(root,row,false)??await simulateExperiment(root,id,row.approval,signal,script(row.template,o?.maxBranches,!!o?.compute));
    if(!clearToContinue(result))break;
  }
}
