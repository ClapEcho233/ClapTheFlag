import { writeSync } from 'node:fs';
import { Ledger } from '../src/runtime/ledger.js';
import { EvidenceStore } from '../src/evidence/store.js';
import { runNote } from '../src/offline/run.js';
import { example } from '../src/offline/team.js';
import { answer, tool } from '../src/offline/fixtures.js';

const [file,judge,stage]=process.argv.slice(2);
if (!file || !judge || !stage) throw new Error('Missing crash fixture');
let trial='';
function crash() {
  writeSync(1,trial);
  process.kill(process.pid,'SIGKILL');
}
const transfer=['transferred','arranged','acknowledged'].includes(stage);
if (stage==='acknowledged') {
  const save=EvidenceStore.prototype.saveTeam;
  EvidenceStore.prototype.saveTeam=function(...args) {
    const revision=save.apply(this,args);
    const snapshot=JSON.parse(args[2]);
    if (!snapshot.wake && snapshot.gap?.decided && !snapshot.gap.successor &&
        snapshot.inbox.events.some((e:{status:string})=>e.status==='handled')) crash();
    return revision;
  };
}
const clean=stage==='clean'||stage==='switched';
if (stage==='switched') {
  const switchRoom=Ledger.prototype.cleanRoom;
  Ledger.prototype.cleanRoom=function(...args){
    const result=switchRoom.apply(this,args);
    if (result.accepted) crash();
    return result;
  };
}
if (transfer) {
  const end=Ledger.prototype.endEffect;
  Ledger.prototype.endEffect=function(...args){
    const committed=end.apply(this,args);
    if (committed && (stage==='transferred' && args[4]?.inherited || stage==='arranged' &&
      this.effects(args[0].job).some(e=>e.id===args[1] && e.kind==='arrange'))) crash();
    return committed;
  };
}
let turn=0,session='',manager=0,reservations=0;
await runNote(file,'accepted',{
  ...(stage==='advice'?JSON.parse(process.argv[5]!):example(transfer?'inherit':clean?'clean':'handoff')),
  mockJudge:{identity:JSON.parse(judge),acceptSubmission:()=>{throw new Error('No submit');},deliver:()=>[]},
  onReady:({trialId})=>{trial=trialId;},
  onBoundary:()=>{if (stage==='boundary') crash();},
  supplier:({context,request})=>{
    if(stage==='advice'){
      if(request.purpose==='management')return ++manager===1?
        tool('consult',{mode:'planning',question:'compare',evidence:[]}):tool('arrange',{op:'resume',session,reason:'continue'});
      if(request.purpose==='planning')return tool('advice',{finding:'advisory-finding',verify:'advisory-check'});
      session=request.agent!.session;
      return tool('signal',{kind:'handoff',reason:'pause'});
    }
    if (clean) return tool('request_clean_room',{});
    if (transfer) {
      if (request.purpose==='management') {
        const {branch,snapshot}=JSON.parse(String(context.messages[1]!.content)).published[0];
        return tool('arrange',{op:'start',reason:'copy',inherit:{branch,snapshot}});
      }
      if (++turn===1) return tool('write_file',{path:'work/extract',text:'before crash'});
    }
    return stage==='boundary'?tool('goal',{question:'continue on takeover',basis:[]}):answer('done');
  },
  probe:(phase,request)=>{
    if(stage==='advice' && phase==='reserved' && request.purpose==='main' && ++reservations===2)crash();
    if (stage==='clean' && phase==='reserved' && request.epoch===2) crash();
    if (stage==='unknown' && phase==='received' && request.purpose==='management') crash();
    if (stage==='assigned' && phase==='reserved' && request.agent?.handoff) crash();
  },
});
