import {writeSync} from 'node:fs';
import {fauxAssistantMessage,fauxToolCall} from '@earendil-works/pi-ai';
import {LocalTrace} from '../src/runtime/trace.js';
import {example} from '../src/offline/team.js';
import {runNote} from '../src/offline/run.js';
import {answer} from '../src/offline/fixtures.js';
import {usage} from './runtime-lab.js';

export function recoveryScenario(team:boolean,compressed:boolean) {
  const base=example('direct');
  return {...(team && {team:{...base.team,reviewMicros:3000000}}),
    config:{...base.config,allowCompaction:compressed,maxTokens:8_000_000}};
}

if (import.meta.main) {
  const [file,identity,mode,stage]=process.argv.slice(2);
  if (!file || !identity || !mode || !stage) throw new Error('Missing test scenario');
  const team=mode==='team', compressed=stage!=='plain';
  let rounds=0, trial='';
  const write=LocalTrace.prototype.write;
  LocalTrace.prototype.write=function(type,fields) {
    const r=write.call(this,type,fields);
    if (type==='compaction_committed' && stage==='summary' || type==='round_end' &&
        (stage==='plain' && rounds===1 || stage==='tail' && rounds===4)) {
      writeSync(1,trial);
      process.kill(process.pid,'SIGKILL');
    }
    return r;
  };
  await runNote(file,'accepted',{...recoveryScenario(team,compressed),
    mockJudge:{identity:JSON.parse(identity),acceptSubmission:()=>{throw new Error('Premature answer');},deliver:()=>[]},
    onReady:({trialId})=>{trial=trialId;},
    supplier:({request})=>{
      if(request.purpose==='compression')return {...answer('saved proof for solver'),usage:usage(5)};
      if(request.purpose!=='main' || ++rounds>4)throw new Error('Missing summary');
      return {reply:fauxAssistantMessage([
        {type:'text',text:'decision-'+rounds+' '+(compressed && rounds<4?String(rounds).repeat(41000):'short')},
        team?fauxToolCall('board_read',{}):fauxToolCall('ask_memory',{query:'room'})
      ],{stopReason:'toolUse'}),usage:usage(5)};
    }});
  throw new Error('Expected a terminated worker');
}
