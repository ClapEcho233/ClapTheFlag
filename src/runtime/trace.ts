// Local owner copy. No reader in the solver, recovery, scoring or report paths.
import { closeSync, constants, fstatSync, ftruncateSync, lstatSync, openSync, readSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { AssistantMessage, TranscriptContext } from '@earendil-works/pi-ai';
import type { Attempt, Binding } from './ledger.js';
import type { Agent } from '../team/plan.js';

export const tracePolicy = Object.freeze({ format: 'ctf-jsonl/1', retention: 'until deleted', audience: 'local owner' });

export function tracePath(directory:string, trialId:string) {
  if (!/^[a-f0-9-]{36}$/.test(trialId)) throw new Error('Invalid trace identity');
  return join(directory, trialId+'.trace.jsonl');
}

function checkHeader(fd:number, trialId:string) {
  const prefix=Buffer.alloc(128);
  const size=readSync(fd,prefix,0,prefix.length,0);
  if (!prefix.toString('utf8',0,size).startsWith(`{"v":1,"trialId":"${trialId}",`))
    throw new Error('Trace identity mismatch');
}

// A trace can repeat a source in many requests. Remove the whole private
// copy on explicit withdrawal, including when the writer is no longer alive.
export function withdrawLocalTrace(directory:string, trialId:string) {
  if (!/^[a-f0-9-]{36}$/.test(trialId)) return;
  const path=tracePath(directory,trialId);
  const st=lstatSync(path,{throwIfNoEntry:false});
  if (!st) return;
  if (!st.isFile() || st.nlink!==1 || st.uid!==process.getuid?.()) throw new Error('Unsafe trace');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    checkHeader(fd,trialId);
    unlinkSync(path);
  } finally { closeSync(fd); }
}

// A process can die mid-write. Only on an authorized resume, discard an
// unterminated suffix so that every retained line is independently readable.
function repairTail(fd:number, size:number) {
  const buf=Buffer.alloc(8192);
  while (size>0) {
    const n=Math.min(size,buf.length);
    size-=n;
    if (readSync(fd,buf,0,n,size)!==n) throw new Error('Trace changed');
    const end=buf.subarray(0,n).lastIndexOf(10);
    if (end>=0) { if (end+1!==n) ftruncateSync(fd,size+end+1); return; }
  }
  throw new Error('Missing trace header');
}

export function publicBlocks(reply:AssistantMessage) {
  // No reasoning blocks, signatures, error bodies, response metadata or
  // arbitrary SDK properties. Public text may contain tagged reasoning.
  return reply.content.flatMap<unknown>(b=>{
    if (b.type==='text' && typeof b.text==='string') return [{type:'text',text:publicText(b.text)}];
    if (b.type==='toolCall') return [{type:'toolCall',id:b.id,name:b.name,arguments:b.arguments}];
    return [];
  });
}

// A faux supplier can return ordinary assistant text and tools together.
// Apply the same private-block exclusion to later copies of that message.
export function publicHistory(messages:TranscriptContext['messages']) {
  return messages.map(m=>m.role==='assistant' ? {...m,content:publicBlocks(m)} : m);
}

function publicText(text:string) {
  return text.replace(/<(think|analysis|reasoning)\b[^>]*>[\s\S]*?(?:<\/\1\s*>|$)/gi,'[private]');
}

export type TraceWriter=Pick<LocalTrace,'branch'|'round'|'request'|'write'>;

function requestFields(attempt:Attempt,body:object) {
  return {requestId:attempt.id,purpose:attempt.purpose,action:attempt.action,
    ...(attempt.agent && {agent:attempt.agent}),previous:attempt.previous,payload:attempt.payload,upper:attempt.upper,body};
}

// One owner file, independent cursors. A sibling can start another turn
// while this session is waiting for a response or a sandboxed command.
export function sessionTrace(owner:TraceWriter,agent:Agent):TraceWriter {
  let round=0,roundId:string|undefined;
  let binding:Binding;
  const write=(type:string,fields:object={})=>owner.write(type,{jobId:binding.job,epoch:binding.epoch,
    rootBranchId:binding.branch,branchId:agent.branch,agent,round,roundId,...fields});
  return {
    branch(b,n){binding=b;round=n;roundId=undefined;write('branch');},
    round(n,id){round=n;roundId=id;},
    request(attempt,body){write('request',requestFields(attempt,body));},
    write,
  };
}

export class LocalTrace {
  #fd:number|undefined;
  readonly #credential:string;
  #branch?:Binding;
  #round=0;
  #action:string|undefined;
  #ended=false;
  #failed=false;
  readonly file:string;
  constructor(directory:string, readonly trialId:string, credential='', resume=false,
    private readonly observe?:(event:object)=>void) {
    this.#credential=credential;
    this.file=tracePath(directory,trialId);
    try {
      const {O_APPEND,O_CREAT,O_EXCL,O_NOFOLLOW,O_NONBLOCK,O_RDWR}=constants;
      this.#fd=openSync(this.file,O_RDWR|O_APPEND|O_NOFOLLOW|O_NONBLOCK|(resume?0:O_CREAT|O_EXCL),0o600);
      const s=fstatSync(this.#fd);
      if (!s.isFile() || s.uid!==process.getuid?.() || s.nlink!==1 || (s.mode&0o077))
        throw new Error('Unsafe trace');
      if (resume) {
        checkHeader(this.#fd,trialId);
        repairTail(this.#fd,s.size);
      }
    } catch { this.#fail(); }
  }

  #fail() {
    this.#failed=true;
    if (this.#fd!==undefined) {
      try { closeSync(this.#fd); } catch { /* report once below */ }
      this.#fd=undefined;
    }
    console.error('本地 JSONL 轨迹不完整，未更改求解或计量。');
  }
  get status() { return this.#failed ? 'incomplete' : this.#ended ? 'complete' : 'open'; }

  branch(binding:Binding, rounds:number) {
    this.#branch=binding;
    this.#round=rounds;
    this.#action=undefined;
    this.write('branch');
  }
  round(number:number, action:string) { this.#round=number; this.#action=action; }
  request(attempt:Attempt, body:object) {
    this.write('request',requestFields(attempt,body));
  }
  write(type:string, fields:object={}) {
    if (this.#fd===undefined || this.#ended) return;
    try {
      const binding=this.#branch;
      const event={v:1,trialId:this.trialId,at:Date.now(),type,jobId:binding?.job,
        branchId:binding?.branch,epoch:binding?.epoch,round:this.#round,roundId:this.#action,...fields};
      // Don't censor challenge data based on names like password/token/flag.
      // The transport credential is host data even if a response echoes it.
      const line=JSON.stringify(event, this.#credential ? (_,v)=>typeof v==='string' && v.includes(this.#credential)
        ? v.replaceAll(this.#credential,'[credential]') : v : undefined);
      if (this.#credential && line.includes(JSON.stringify(this.#credential).slice(1,-1)))
        throw new Error('Protected value');
      const s=fstatSync(this.#fd);
      if (s.nlink!==1 || (s.mode&0o077)) throw new Error('Trace no longer private');
      writeFileSync(this.#fd,line+'\n');
      if (this.observe) this.observe(JSON.parse(line));
      if (type==='end') this.#ended=true;
    } catch { this.#fail(); }
  }
  [Symbol.dispose]() {
    if (this.#fd===undefined) return;
    if (!this.#ended) this.write('interrupted');
    if (this.#fd!==undefined) {
      const fd=this.#fd;
      this.#fd=undefined;
      try { closeSync(fd); } catch { this.#fail(); }
    }
  }
}
