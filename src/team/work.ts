import type { SolverMemory } from '../evidence/session.js';
import { archiveResult, MAX_FIELD_BYTES } from '../evidence/capture.js';
import type { Calls } from '../runtime/calls.js';
import { digest } from '../runtime/policy.js';
import { inspectWorkspace, type Workspace } from '../runtime/workspace.js';
import { prepareInheritance, readPublication, type Inheritance } from '../runtime/work.js';
import type { Agent } from './plan.js';

// Recheck every branch, including suspended work, without granting a file view.
export function workReadable(root:Calls, memory:SolverMemory, agents:Agent[]) {
  const {book,binding}=root;
  const {store,options:{trialId}}=memory;
  if (!book.verifyWork(binding)) return false;
  return agents.every(a=>!book.workProof(binding,a.branch,a.worker) ||
    store.workReadable({trialId,id:'solver:'+a.branch,workerId:a.worker,branchId:a.branch},book,binding));
}

// The shared index only names committed snapshots from the currently authorized isolation group.
export class TeamFiles {
  constructor(private root:Calls,private memory:SolverMemory,private agents:()=>Agent[]) {
    if (!root.book.state(root.binding.job).plan.team?.options.inheritWork) throw new Error('No file sharing grant');
  }

  readable() {
    return workReadable(this.root,this.memory,this.agents());
  }

  private source(branch:unknown) {
    const a=this.agents().find(a=>a.branch===branch);
    if (!a || !this.readable()) throw new Error('Publication unavailable');
    const {book,binding}=this.root;
    const ws=book.solverWorkspace(binding,a);
    return {ws,state:book.workState(binding,inspectWorkspace(ws))};
  }

  index() {
    const {book,binding}=this.root;
    const allowed=new Map(this.agents().map(a=>[a.branch,book.workProof(binding,a.branch,a.worker)]));
    return book.effects(binding.job).flatMap(({id,kind,work:w,state})=>state==='done' && w?.commit &&
      w.settlement?.publication==='committed' && allowed.get(w.branch)===w.workspace ?
      [{branch:w.branch,snapshot:w.commit.hash,sequence:w.commit.sequence,bytes:w.commit.bytes,
        action:id,tool:kind,exit:w.settlement.exit,reason:w.settlement.reason}]:[])
      .sort((a,b)=>a.sequence-b.sequence);
  }

  read(args:Record<string,unknown>) {
    if (!this.readable()) throw new Error('Unavailable');
    if (args.snapshot===undefined && args.version===undefined)
      return this.index().filter(r=>!args.branch || args.branch===r.branch);
    if (typeof args.snapshot!=='string') throw new Error('Missing snapshot');
    const {ws,state}=this.source(args.branch);
    const page=readPublication(ws,state,args.snapshot,args);
    const result=archiveResult('read_file',JSON.stringify(page),MAX_FIELD_BYTES);
    if (result.state!=='stored' || result.truncated) throw new Error('Unavailable');
    return JSON.parse(result.text) as object;
  }

  prepare(source:Inheritance) {
    const {ws,state}=this.source(source.branch);
    return prepareInheritance(ws,state,source);
  }

  inherit(source:Inheritance,a:Agent,target:Workspace,local:SolverMemory) {
    const {book,binding,trace,signal}=this.root;
    const id=digest(['inherit_work',binding.branch,a.session,source]);
    const prior=book.effects(binding.job).find(e=>e.id===id);
    const proof=inspectWorkspace(target);
    if (prior) {
      if (prior.state!=='done' || prior.kind!=='inherit_work' || prior.hash!==digest(source) ||
          prior.work?.branch!==a.branch || prior.work.workspace!==proof || !prior.work.commit ||
          !prior.work.settlement?.inherited) throw new Error('Unsettled transfer');
      local.reconcileWork(id);
      return prior.work.commit.hash;
    }
    const prepared=this.prepare(source);
    const {head,versions}=book.workState(binding,proof);
    if (head.branch!==a.branch || head.base || book.beginEffect(binding,id,'inherit_work',source,head,a)!=='execute')
      throw new Error('Copy conflict');
    const {files,change}=prepared.copy(target,head,id,signal);
    const output={inherited:prepared.inherited,files,snapshot:change.hash};
    const ref=local.capture(id,{tool:'inherit_work',staged:true,name:'work/',version:versions[0]!,versions,
      args:source,result:JSON.stringify(output),exit:'success'});
    if (!this.readable() || !book.endEffect(binding,id,digest(output),change,{
      ...ref,exit:0,reason:null,publication:'committed',inherited:prepared.inherited,
      index:{base:'',changes:files.map(f=>({kind:'added',version:f.version,incomplete:f.incomplete}))},
    })) throw new Error('Uncommitted transfer');
    local.reconcileWork(id);
    trace?.write('work_inherited',{agent:a,action:id,...output,bytes:change.bytes});
    return change.hash;
  }
}
