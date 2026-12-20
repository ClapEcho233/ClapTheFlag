import { convertToLlm } from '@earendil-works/pi-coding-agent';
import { randomUUID } from 'node:crypto';
import { runAgentLoop, type AgentTool } from '@earendil-works/pi-agent-core';
import { normalizeContext, type Message } from '@earendil-works/pi-ai';
import { Calls, Refusal } from '../runtime/calls.js';
import { derived, firstTurnParts, outputStatus } from '../runtime/policy.js';
import type { PublicTask } from '../material.js';
import { advisorMessages, advisorTask, type Agent } from './plan.js';
import { sanitize, type Resumption } from '../runtime/loop.js';
import { compactHistory, summaryText, type BoardScope, type Checkpoint } from '../runtime/context.js';

type Params={
  calls:Calls; agent:Agent; tools:AgentTool[]; task:PublicTask; input:object;
  board:BoardScope; refresh:()=>void;
  resumption?:Resumption;
  history:Message[]; manager?:{checkpoint?:Checkpoint}; stop:()=>boolean; floor:()=>number;
  valid:()=>boolean; notices:(messages:Message[])=>string; deadline:number; now:()=>number; save:()=>void;
  submitted:(id:string,messages:Message[])=>void; turn:(id:string)=>void;
};

// One wake or consultation. Pi retains control over every model/tool exchange.
// The controller cannot transform a prose reply into a lifecycle command.
export async function advise(p:Params) {
  const {calls,agent,tools,history}=p;
  const {limits,team}=calls.book.state(calls.binding.job).plan;
  const perspective=team?.options.perspective;
  if (agent.role==='main' || perspective && (agent.role!=='independent' || history.length || p.manager))
    throw new Refusal('authorization');
  const parts=firstTurnParts(p.task);
  const versions=parts.flatMap(x=>x.versions!);
  const deadline=new AbortController();
  const timer=setTimeout(()=>deadline.abort(),Math.min(2147483647,Math.max(0,p.deadline-p.now())));
  const signal=AbortSignal.any([calls.signal,deadline.signal]);
  const valid=()=>!signal.aborted && p.now()<p.deadline && p.valid();
  const release=calls.require(valid);
  // Only this wake / consultation. A new one starts without a prior.
  const adviceWindow=team?.options.waitForAdvice==='measured'?{deadline:p.deadline,longestMs:0}:undefined;
  // Only refresh the clock. Keep the authorized task and board snapshot
  // fixed throughout a wake, including across multiple Pi decisions.
  const capture=()=>JSON.stringify({task:calls.diagnostic || perspective?advisorTask(p.task):p.task,...p.input});
  let snapshot:string|undefined;
  const frame=(refresh=false)=>{
    if(refresh || snapshot===undefined)snapshot=capture();
    let value=snapshot;
    if(calls.showAdvisorLimits){
      const {at,plan}=calls.book.state(calls.binding.job);
      const left=Math.min(p.deadline,plan.solveAt)-Math.max(at,p.now());
      value=JSON.stringify({...JSON.parse(snapshot),callLimits:{
        secondsLeft:Math.max(0,Math.floor(left/1000)),...outputStatus(limits.maxOutputTokens)}});
    }
    calls.advisorInput(agent,value);
    return advisorMessages(agent.role,value,perspective);
  };
  let action='',prepared:Message[]=[],checkpoint=p.manager?.checkpoint;
  const currentSummary=()=>!checkpoint?.board?.length || p.board.current(checkpoint.board);
  try {
    let messages=frame();
    // Pi attaches tool declarations to the system message. Only the
    // user payload may be replaced when refreshing the board index.
    await runAgentLoop(messages,{messages:[],tools},{
      model:calls.piModel,toolExecution:'sequential',convertToLlm,
      prepareRequest:({context})=>{
        return {context:{...context,messages:[context.messages[0]!,messages[1],...history]}};
      },
      finishTurn:turn=>{
        if (!valid() || calls.lastFailure) return {action:'end'};
        const exchange=sanitize([turn.message,...turn.toolResults]);
        history.splice(0,history.length,...prepared.slice(2),...(!calls.diagnostic || turn.toolResults.length?exchange:[]));
        p.save();
        if (perspective || p.stop()) return {action:'end'};
        return undefined;
      },
    },()=>{},signal,calls.stream(async context=>{
      if (!valid()) throw new Refusal('aborted');
      action=randomUUID();
      p.turn(action);
      prepared=context.messages.slice();
      if(calls.showAdvisorLimits) {
        messages=frame();
        prepared[1]=messages[1];
      }
      const rebuild=()=>{
        // Later answers can quote the invalid summary. Reopen this same
        // session from a freshly authorized index and its public task.
        checkpoint=undefined;
        if(p.manager)delete p.manager.checkpoint;
        history.length=0;
        calls.summary(undefined);
        p.refresh();
        messages=frame(true);
        prepared=[context.messages[0]!,messages[1]];
        p.save();
        return p.notices(prepared);
      };
      let notice=p.notices(prepared);
      if(!currentSummary())notice=rebuild();
      const extra=():Message[]=>notice?[{role:'user',timestamp:0,content:notice}]:[];
      const outgoingFor=(m:Message[])=>normalizeContext({messages:[...m,...extra()]});
      const size=(m:Message[])=>calls.inputSize(outgoingFor(m));
      const manifest=[...parts.map(({category,versions})=>({category,versions})),
        ...(!perspective?[derived('history',versions),derived('brief',versions),derived('output',versions)]:[])];
      const enabled=!!calls.book.state(calls.binding.job).plan.features?.allowCompaction;
      calls.summary(checkpoint && summaryText(checkpoint));
      const compacted=enabled && prepared.length>2 && await compactHistory({calls,agent,board:p.board,messages:prepared,previous:checkpoint,enabled,
        overflow:size(prepared)+limits.maxOutputTokens>limits.contextWindow,valid,signal,
        manifest,protectInput:p.floor(),size,commit:(next,point)=>{
          checkpoint=point;
          history.splice(0,history.length,...next.slice(2));
          if(p.manager)p.manager.checkpoint=point;
          p.save();
        }});
      if(compacted)prepared=compacted.messages;
      if(!currentSummary())notice=rebuild();
      if(size(prepared)+limits.maxOutputTokens>limits.contextWindow)throw new Refusal('window');
      const base=outgoingFor(prepared);
      const protectInput=p.floor();
      const marker=history.length?p.resumption?.(action,base,manifest,protectInput):undefined;
      const outgoing=marker?.context??base;
      calls.brief('',[notice,marker?.content].filter((v):v is string=>!!v));
      return {agent,action,purpose:agent.role,protectInput,context:outgoing,manifest,authorized:currentSummary,
        ...(adviceWindow && {adviceWindow}),
        onSubmission:r=>p.submitted(r.id,outgoing.messages)};
    }));
    return calls.lastFailure?.reason ?? (valid()?undefined:'aborted');
  } finally {clearTimeout(timer);release();}
}
