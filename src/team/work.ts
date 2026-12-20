import type { SolverMemory } from '../evidence/session.js';
import { archiveResult, MAX_FIELD_BYTES } from '../evidence/capture.js';
import type { Calls } from '../runtime/calls.js';
import { digest } from '../runtime/policy.js';
import { inspectWorkspace, type Workspace } from '../runtime/workspace.js';
import { prepareInheritance, readPublication, type Inheritance } from '../runtime/work.js';
import type { Agent } from './plan.js';

// Recheck every branch, including suspended work, without granting a file view.
export function workReadable(root:Calls, memory:SolverMemory, agents:Agent[], expired?:()=>void) {
  const {book,binding}=root;
  const {store,options:{trialId}}=memory;
  if (!book.verifyWork(binding,expired)) return false;
  return agents.every(a=>!book.workProof(binding,a.branch,a.worker) ||
    store.workReadable({trialId,id:'solver:'+a.branch,workerId:a.worker,branchId:a.branch},
      book,binding,expired,memory.options.teamRevision?.()));
}

// The shared index only names committed snapshots from the currently authorized isolation group.
export class TeamFiles {
  constructor(private root:Calls,private memory:SolverMemory,private agents:()=>Agent[]) {
    const options=root.book.state(root.binding.job).plan.team?.options;
    if (!options?.inheritWork && !options?.sharePublished) throw new Error('No file sharing grant');
    this.explicit=!!options.sharePublished;
  }

  private readonly explicit:boolean;

  readable() {
    const {book,binding}=this.root;
    const sources=this.explicit ? book.state(binding.job).collaboration!.leases
      .filter(l=>l.root===binding.branch && l.agent.role==='main').map(l=>l.agent) : this.agents();
    return workReadable(this.root,this.memory,sources);
  }

  private source(branch:unknown) {
    if (this.explicit) throw new Error('No workspace grant');
    const a=this.agents().find(a=>a.branch===branch);
    if (!a || !this.readable()) throw new Error('Publication unavailable');
    const {book,binding}=this.root;
    const ws=book.solverWorkspace(binding,a);
    return {ws,state:book.workState(binding,inspectWorkspace(ws))};
  }

  index() {
    if (this.explicit) throw new Error('No snapshot grant');
    const {book,binding}=this.root;
    const allowed=new Map(this.agents().map(a=>[a.branch,book.workProof(binding,a.branch,a.worker)]));
    return book.effects(binding.job).flatMap(({id,kind,work:w,state})=>state==='done' && w?.commit &&
      w.settlement?.publication==='committed' && allowed.get(w.branch)===w.workspace ?
      [{branch:w.branch,snapshot:w.commit.hash,sequence:w.commit.sequence,bytes:w.commit.bytes,
        action:id,tool:kind,exit:w.settlement.exit,reason:w.settlement.reason}]:[])
      .sort((a,b)=>a.sequence-b.sequence);
  }

  // A new Solver or a returning rotation receives this directory. Recheck
  // source grants again if it subsequently reads or copies an entry.
  directory(a:Agent) {
    if (!this.explicit || a.role!=='main')return [];
    const {book,binding}=this.root;
    if(!book.effects(binding.job).some(e=>e.state==='done' && e.work?.shared && e.work.shared.branch!==a.branch) ||
       !this.readable())return [];
    const entries=book.readPublished(binding,a,{});
    return Array.isArray(entries)?entries.filter(item=>item.branch!==a.branch):[];
  }

  selected(args:Record<string,unknown>,a:Agent,target:Workspace,local:SolverMemory) {
    const {book,binding}=this.root;
    if (!this.explicit || !this.readable() || a.role!=='main') throw new Error('Unavailable');
    if (args.inherit===true) {
      const {branch,snapshot,version}=args;
      if (typeof branch!=='string' || typeof snapshot!=='string' || typeof version!=='string' ||
          args.start!==undefined || args.end!==undefined || book.workState(binding,inspectWorkspace(target)).head.base)
        throw new Error('Expected an explicit version and fresh target');
      return {snapshot:this.inherit({branch,snapshot,versions:[version]},a,target,local)};
    }
    const page=book.readPublished(binding,a,args);
    return this.display(page);
  }

  read(args:Record<string,unknown>) {
    if (!this.readable()) throw new Error('Unavailable');
    if (args.snapshot===undefined && args.version===undefined)
      return this.index().filter(r=>!args.branch || args.branch===r.branch);
    if (typeof args.snapshot!=='string') throw new Error('Missing snapshot');
    const {ws,state}=this.source(args.branch);
    const page=readPublication(ws,state,args.snapshot,args);
    return this.display(page);
  }

  private display(page:object) {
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
    const selected=this.explicit?book.preparePublished(binding,a,source):undefined;
    const prior=book.effects(binding.job).find(e=>e.id===id);
    const proof=inspectWorkspace(target);
    if (prior) {
      if (prior.state!=='done' || prior.kind!=='inherit_work' || prior.hash!==digest(source) ||
          prior.work?.branch!==a.branch || prior.work.workspace!==proof || !prior.work.commit ||
          !prior.work.settlement?.inherited) throw new Error('Unsettled transfer');
      local.reconcileWork(id);
      return prior.work.commit.hash;
    }
    const prepared=selected??this.prepare(source);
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
