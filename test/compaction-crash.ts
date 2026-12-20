import {fauxAssistantMessage, fauxToolCall, type Message} from '@earendil-works/pi-ai';
import {Calls} from '../src/runtime/calls.js';
import {Ledger} from '../src/runtime/ledger.js';
import {compactHistory, type Checkpoint} from '../src/runtime/context.js';
import {digest} from '../src/runtime/policy.js';
import {usage} from './runtime-lab.js';

export const user=(content:string):Message=>({role:'user',content,timestamp:0});
export const start:Message[]=[{role:'system',content:'Fixed task constraints',timestamp:0},user('Original question')];
export const turn=(id:string,n:number,count=1):Message[]=>{
  const calls=Array.from({length:count},(_,i)=>fauxToolCall('read_trace',{id},{id:id+'-'+i}));
  return [fauxAssistantMessage(calls,{stopReason:'toolUse',timestamp:0}),...calls.map(c=>({
    role:'toolResult' as const,toolCallId:c.id,toolName:c.name,content:[{type:'text' as const,text:id+' '+'.'.repeat(n)}],
    timestamp:0,isError:false}))];
};
export const large=[...start,...turn('early',2500,2),...turn('recent',40200,2)];
export const split=[...start,...turn('early',2500,2),user('new question'),...turn('middle',3200),...turn('recent',40200,2)];
export const size=(m:Message[])=>Buffer.byteLength(JSON.stringify(m));
export const options=(calls:Calls,messages:Message[],previous?:Checkpoint)=>({calls,messages,previous,
  enabled:true,manifest:[{category:'history' as const,versions:['v1']}],overflow:true,protectInput:500,
  size,signal:calls.signal,valid:()=>true});

// A single fixed, split turn, rediscovered from the exact same message IDs on recovery.
if(import.meta.main) {
  const [filename,job,at]=process.argv.slice(2);
  if (!filename || !job || !at) throw new Error('Missing crash fixture');
  const clock=()=>101;
  const book=new Ledger(filename,clock);
  const binding=book.state(job).active;
  const kill=()=>process.kill(process.pid,'SIGKILL');
  let sent=0;
  const calls=new Calls(book,binding,()=>{
    if(++sent===2 && at==='in-flight')kill();
    return {reply:fauxAssistantMessage('summary part '+sent),usage:usage(10)};
  },clock,phase=>{
    if(phase==='delivered' && sent===1 && at==='first')kill();
  });
  await compactHistory({...options(calls,split),commit:(messages,point)=>{
    if(at==='pre-commit')kill();
    book.checkpoint(binding,'generation',{history:digest({messages,point})});
    if(at==='committed')kill();
  }});
  throw new Error('Missed crash boundary');
}
