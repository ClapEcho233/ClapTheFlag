import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdirSync,mkdtempSync,readdirSync,realpathSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test,type TestContext} from 'node:test';
import {stream} from '../src/experiment/rehearse.js';
import {simulateCheck} from '../src/provider/check.js';
import {commandStatus} from '../src/provider/command.js';
import {freezePractice,previewCheck,profile,pythonOption,type Practice,type ProviderTeam} from '../src/provider/plan.js';
import {allocation,type ComputeRecord} from '../src/runtime/compute.js';
import {Ledger} from '../src/runtime/ledger.js';
import {Evaluation} from '../src/evaluation.js';

const kits={pythonKits:['misc','scientific'] as const,kitMemoryMiB:256};
const maximum={cpuSeconds:8,memoryBytes:256<<20};
const defaults={cpuSeconds:4,memoryBytes:256<<20};
const light={cpuSeconds:2,memoryBytes:64<<20};
const fullPlan={...defaults,maxCpuSeconds:8,maxMemoryBytes:256<<20,totalCpuSeconds:900};
const team:ProviderTeam={cleanRoomRetries:0,options:{
  management:true,pages:false,planning:false,independent:false,solvers:1,requests:1,maxBranches:2,
  reviewMicros:900000,reviewSec:300,handoffSec:5,storageBytes:1_000_000,
  privateWork:true,pythonKits:[...kits.pythonKits],kitMemoryMiB:256,
}};
const enabled=process.env.CTF_TEST_PYTHON_KITS==='1';

function fixture(t:TestContext,expected:string) {
  const root=realpathSync(mkdtempSync(join(tmpdir(),'solver-kits-')));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const directory='sample',dir=join(root,directory);
  mkdirSync(join(dir,'private'),{recursive:true});
  const sha=(s:string)=>createHash('sha256').update(s).digest('hex');
  const csv='1,2,3,4\n';
  writeFileSync(join(dir,'samples.csv'),csv);
  writeFileSync(join(dir,'task.json'),JSON.stringify({id:'colored-samples',source:'synthetic',
    prompt:'Compute the requested summary of the samples.',origin:'local',index:'fixture',category:'practice',
    asset:'samples.csv',sha256:sha(csv)}));
  writeFileSync(join(dir,'private','expected.sha256'),sha(expected),{mode:0o400});
  return {root,directory,capMicros:1_000_000};
}

test('T25 explicit Python selection is canonical and leaves ordinary practice unchanged when absent',t=>{
  const args=['--public','sample','--kit-memory-mib=256','--python-kits=scientific,misc'];
  assert.deepEqual(pythonOption(args),kits);
  assert.deepEqual(args,['--public','sample']);
  assert.equal(pythonOption(args),undefined);
  for(const selection of [['--kit-memory-mib=256'],['--python-kits=misc,misc'],['--python-kits=external'],
    ['--python-kits=misc','--kit-memory-mib=257'],['--python-kits=misc','--kit-memory-mib=1e2']])
    assert.throws(()=>pythonOption(selection));
  const practice=fixture(t,'example');
  const off=profile('flash',practice);
  assert.deepEqual(profile('flash',{...practice,pythonKits:[]}).preview,off.preview);
  assert.equal(off.preview.pythonKits,undefined);
  assert.equal(off.preview.tools.includes('list_files'),false);
  assert.doesNotMatch(JSON.stringify(off.body),/Pillow|numpy|libraries|kitMemoryMiB/);
});

type Budget=NonNullable<ReturnType<Ledger['computeUsage']>>;
type Reply={result:string;exit:number|null;reason:string|null;compute:{record:ComputeRecord;budget:Budget};
  id:string;paused:{session:string}[];work:{publication:string;changes:{path:string;version:string}[]}};
type Step={name:string;args:object};
type Script=Generator<Step,void,Reply>;
const python=(code:string,extra:object={}):Step=>({name:'run_command',args:{command:'python3',code,...extra}});
const list={name:'list_files',args:{}};
const submit=(candidate:string)=>({name:'ctf_submit',args:{candidate}});
function settled(reply:Reply,resources=defaults,success=true) {
  assert.ok(reply.compute,JSON.stringify(reply).slice(0,400));
  const {record,budget}=reply.compute;
  assert.equal(record.stage,'settled');
  assert.deepEqual(record.effective,resources);
  assert.equal(record.reading.exit,reply.exit);
  assert.equal(record.reading.reason,reply.reason);
  assert.ok(record.reading.cpuMicros>0 && record.reading.peakBytes>0);
  assert.equal(budget.active+budget.heldCpuSeconds+budget.heldMemoryBytes,0);
  assert.equal(budget.remainingCpuMicros,900_000_000-budget.usedCpuMicros);
  if(success){
    assert.equal(reply.exit,0,reply.result);
    assert.equal(reply.reason,null);
  }
  return record;
}

// The transport emits tool calls only. Each next step reads the result Pi
// actually sent back, including branch transitions, file versions and usage.
async function exercise(practice:Practice & {root:string},script:Script) {
  const {root}=practice;
  const preview=await previewCheck('flash',practice,root);
  assert.equal(preview.workspaceNetwork,false);
  assert.deepEqual(preview.pythonKits?.compute,fullPlan);
  assert.equal(preview.pythonKits?.wallSeconds,12);
  for(const role of preview.team?.roles??[])
    assert.equal(role.tools.includes('run_command'),role.purpose==='main');
  let n=0,failure:unknown;
  const result=await simulateCheck(root,'flash',preview.approval,AbortSignal.timeout(90000),async(_url,init)=>{
    try{
      const wire=String(init?.body);
      assert.doesNotMatch(wire,/\/data\/python-kits\/|CTF_BWRAP|synthetic-auth-sentinel|expected\.sha256/);
      const body=JSON.parse(wire);
      const command=body.tools.find((t:{function:{name:string}})=>t.function.name==='run_command')?.function;
      assert.ok(command?.parameters.properties.libraries && command.parameters.properties.resources);
      assert.match(command.description,/Pillow.*misc.*numpy.*scientific.*wave.*默认 4 CPU 秒、256 MiB.*8 秒、256 MiB.*12 秒/);
      const last=body.messages.findLast((m:{role:string})=>m.role==='tool');
      const next=script.next(last?JSON.parse(last.content):undefined);
      assert.ok(!next.done,'Unexpected request after submission');
      return stream(body.model,false,next.value,++n);
    } catch(error) { failure=error;throw error; }
  },practice);
  if(failure)throw failure;
  assert.ok(result.ok,JSON.stringify({reason:result.reason,requests:n,commands:result.commands}));
  assert.equal(result.requests,n);
  assert.equal(result.network,false);
  assert.equal(result.pending+result.heldMicros,0);
  assert.equal(result.cleanup,'released');
  const status=commandStatus(root,preview.approval);
  assert.ok(status.accepted && status.independent && status.compute);
  assert.equal(status.compute.running+status.compute.active,0);
  assert.deepEqual(status.compute.plan,fullPlan);
  return status;
}

const moduleCode=`import wave, struct
def samples():
    with wave.open("work/tone.wav","rb") as f:
        assert f.getframerate()==8000 and f.getsampwidth()==2 and f.getnchannels()==1
        return list(struct.unpack("<4h", f.readframes(4)))`;
const loadModule='import sys\nsys.path.insert(0,"work")\nfrom local_samples import samples\n';
if(enabled)test('T07 T25 T31 Pi selects all four environments and reuses a module, CSV, PCM WAV and PNG',async t=>{
  const fixtureData=fixture(t,'30');
  const {root,capMicros}=fixtureData;
  const frozen=await freezePractice(root,'flash',capMicros,false,[],undefined,undefined,undefined,false,kits);
  assert.deepEqual(frozen.pythonKits?.compute,fullPlan);
  assert.equal(frozen.sent,0);
  const practice={...fixtureData,...kits,policyId:frozen.id};
  await assert.rejects(previewCheck('flash',{...practice,kitMemoryMiB:192},root),/changed policy/);
  assert.throws(()=>profile('flash',{...practice,egress:{mode:'prompt-only'}}),/Prompt-only/);
  function* steps():Script{
    const info=JSON.parse((yield list).result);
    assert.deepEqual(info.python.libraries,kits.pythonKits);
    assert.equal(info.python.wallSeconds,12);
    assert.equal(info.python.network,false);
    assert.deepEqual(info.compute.plan,fullPlan);
    assert.equal(info.compute.remainingCpuMicros,900_000_000);
    if(process.platform==='linux')assert.equal(info.python.backend,'bubblewrap');
    const write=yield {name:'write_file',args:{path:'work/local_samples.py',text:moduleCode}};
    assert.equal(write.work.publication,'committed');
    const denied=yield python('print("not executed")',{libraries:[],resources:maximum});
    assert.equal(denied.reason,'resource_limit');
    assert.equal(denied.compute.budget.availableCpuSeconds,light.cpuSeconds);
    assert.equal(denied.compute.budget.availableMemoryBytes,light.memoryBytes);
    assert.equal(denied.compute.budget.remainingCpuMicros,900_000_000);
    const basic=yield python(`import csv, wave, struct, importlib.util as u
assert u.find_spec("PIL") is None and u.find_spec("numpy") is None
row=list(map(int,next(csv.reader(open("input")))))
with wave.open("work/tone.wav","wb") as f:
    f.setparams((1,2,8000,0,"NONE","not compressed"))
    f.writeframes(struct.pack("<4h", *row))
`+loadModule+'print(sum(samples()))',{libraries:[],writes:[{path:'work/tone.wav'}]});
    settled(basic,light);
    assert.equal(basic.result.trim(),'10');
    assert.equal(basic.work.publication,'committed');
    const image=yield python(loadModule+`import importlib.util as u
assert u.find_spec("numpy") is None
from PIL import Image
im=Image.new("L",(2,2))
im.putdata(samples())
im.save("work/frame.png")
print(Image.open("work/frame.png").getpixel((1,1)))`,{libraries:['misc'],writes:[{path:'work/frame.png'}]});
    settled(image);
    assert.equal(image.result.trim(),'4');
    assert.equal(image.work.publication,'committed');
    const array=yield python(loadModule+`import numpy as np, importlib.util as u
assert u.find_spec("PIL") is None
print(np.asarray(samples()).sum())`,{libraries:['scientific']});
    settled(array);
    assert.equal(array.result.trim(),'10');
    const both=yield python(loadModule+`import numpy as np, socket
from PIL import Image
try: socket.socket()
except OSError: pass
else: raise RuntimeError("socket unexpectedly allowed")
im=np.asarray(Image.open("work/frame.png"),dtype=np.int64)
print(im.ravel()@np.array(samples()))`);
    settled(both);
    assert.equal(both.result.trim(),'30');
    const infoAfter=JSON.parse((yield list).result);
    assert.equal(infoAfter.files.length,3);
    assert.deepEqual(infoAfter.compute,both.compute.budget);
    yield submit(both.result.trim());
  }
  const status=await exercise(practice,steps());
  assert.equal(status.compute?.settled,4);
  t.diagnostic(JSON.stringify({usedCpuMicros:status.compute?.usedCpuMicros,peakBytes:status.compute?.peakBytes}));
});

if(enabled && process.platform==='linux')test('T07 T25 Linux Pi keeps the requested 128 MiB for both NumPy solve selections',async t=>{
  const resources={cpuSeconds:4,memoryBytes:128<<20};
  const solve='import numpy as np\nprint(np.linalg.solve([[2.,1.],[1.,2.]],[4.,5.]).tolist())';
  function* steps():Script{
    const info=JSON.parse((yield list).result);
    assert.match(info.python.memoryNote,/128 MiB.*numpy\.linalg\.solve.*256 MiB/);
    const mixed=yield python(`import resource,io
assert resource.getrlimit(resource.RLIMIT_AS)==(128<<20,128<<20)
from PIL import Image
import numpy as np
b=io.BytesIO()
Image.new("L",(2,2),5).save(b,"PNG")
x=np.asarray(Image.open(b),dtype=np.int64)
assert np.all(x@x==50)
print("matrix ok",flush=True)
`+solve,{resources});
    settled(mixed,resources,false);
    assert.equal(mixed.reason,null);
    assert.match(mixed.result,/matrix ok/);
    if(mixed.exit===0)assert.match(mixed.result,/\[1\.0, 2\.0\]/);
    else {
      assert.equal(mixed.exit,1);
      assert.match(mixed.result,/OpenBLAS.*[Mm]emory allocation|MemoryError/);
    }
    t.diagnostic('128 MiB mixed solve exit '+mixed.exit);
    const scientific=yield python(solve,{libraries:['scientific'],resources});
    settled(scientific,resources);
    assert.equal(scientific.result.trim(),'[1.0, 2.0]');
    yield submit(scientific.result.trim());
  }
  const status=await exercise({...fixture(t,'[1.0, 2.0]'),...kits},steps());
  assert.equal(status.compute?.settled,2);
});

if(enabled)test('T07 T25 two serial Pi Solvers share the same 900 CPU seconds and keep independent files',async t=>{
  function* steps():Script{
    const first=yield python('from PIL import Image\nImage.new("L",(2,2),3).save("work/one.png")',{writes:[{path:'work/one.png'}]});
    settled(first);
    const checkpoint=yield {name:'explore',args:{op:'checkpoint'}};
    yield {name:'explore',args:{op:'fork',checkpoint:checkpoint.id}};
    const child=JSON.parse((yield list).result);
    assert.deepEqual(child.files,[]);
    assert.deepEqual(child.compute,first.compute.budget);
    const second=yield python('from PIL import Image\nimport numpy as np\nprint(np.asarray(Image.new("L",(2,2),5)).sum())',
      {libraries:['misc','scientific'],resources:maximum});
    const reading=settled(second,maximum).reading;
    assert.equal(second.result.trim(),'20');
    assert.equal(second.compute.budget.usedCpuMicros,first.compute.budget.usedCpuMicros+reading.cpuMicros);
    const branches=yield {name:'explore',args:{op:'list'}};
    yield {name:'explore',args:{op:'return',session:branches.paused[0]!.session}};
    const resumed=JSON.parse((yield list).result);
    assert.equal(resumed.files[0].path,'work/one.png');
    assert.deepEqual(resumed.compute,second.compute.budget);
    const total=yield python('from PIL import Image\nimport numpy as np\nprint(np.asarray(Image.open("work/one.png")).sum())');
    settled(total);
    yield submit(total.result.trim());
  }
  const result=await exercise({...fixture(t,'12'),team},steps());
  assert.equal(result.collaboration?.resumes,1);
  assert.equal(result.compute?.settled,3);
});

if(enabled && process.platform==='linux')test('T07 Linux Pi applies 8 CPU seconds, 12 wall seconds and 256 MiB and charges the reaped program',async t=>{
  let charged=0;
  function account(reply:Reply,success=true) {
    const record=settled(reply,maximum,success);
    charged+=record.reading.cpuMicros;
    assert.equal(reply.compute.budget.usedCpuMicros,charged);
    t.diagnostic(JSON.stringify({...record.reading,wallMs:record.finished-record.startedAt!,charged}));
    return record;
  }
  function* steps():Script{
    for(const resources of [{cpuSeconds:9},{memoryBytes:maximum.memoryBytes+1}]) {
      const rejected=yield python('raise RuntimeError("must not run")',{resources});
      assert.equal(rejected.exit,null);
      assert.equal(rejected.reason,'resource_limit');
      assert.equal(rejected.compute.record.stage,'rejected');
      assert.equal(rejected.compute.budget.usedCpuMicros,0);
    }
    const limits=`import resource, time
assert resource.getrlimit(resource.RLIMIT_CPU)==(8,8)
assert resource.getrlimit(resource.RLIMIT_AS)==(256<<20,256<<20)
`;
    const ok=yield python(limits+`import numpy as np
from PIL import Image
data=bytearray(136<<20)
while time.process_time()<4.15: pass
time.sleep(1.3)
print(np.asarray(Image.new("L",(2,2),7)).sum())`,{resources:maximum});
    const success=account(ok);
    assert.equal(ok.result.trim(),'28');
    assert.ok(success.reading.cpuMicros>=4_000_000 && success.reading.peakBytes>128<<20);
    assert.ok(success.finished-success.startedAt!>5000);
    const failed=yield python(limits+'while time.process_time()<0.25: pass\nraise SystemExit(7)',{resources:maximum});
    assert.equal(failed.exit,7);
    assert.ok(account(failed,false).reading.cpuMicros>=150_000);
    const memory=yield python(limits+`try: bytearray(256<<20)
except MemoryError: print("refused")
else: raise RuntimeError("memory ceiling missing")`,{resources:maximum});
    account(memory);
    assert.equal(memory.result.trim(),'refused');
    const burn=yield python(limits+'while True: pass',{resources:maximum});
    const cpu=account(burn,false);
    assert.ok([137,-9,152,-24].includes(cpu.reading.exit));
    assert.ok(cpu.reading.cpuMicros>=7_000_000 && cpu.reading.reason!=='timeout');
    const slow=yield python(limits+'time.sleep(30)',{resources:maximum});
    const wall=account(slow,false);
    assert.equal(wall.reading.reason,'timeout');
    assert.ok(wall.finished-wall.startedAt!>=11_000);
    const budget=JSON.parse((yield list).result).compute;
    assert.equal(budget.rejected,2);
    assert.equal(budget.settled,5);
    assert.equal(budget.usedCpuMicros,charged);
    assert.equal(budget.remainingCpuMicros,900_000_000-charged);
    // Exercise the final whole-second boundary without burning another
    // quarter hour. The trial above is accounted only from real receipts.
    const remaining=[{...success,reading:{...success.reading,cpuMicros:892_000_001}}];
    assert.equal(allocation(budget.plan,remaining,maximum,0).stage,'rejected');
    assert.equal(allocation(budget.plan,remaining,{cpuSeconds:7},0).stage,'held');
    yield submit(ok.result.trim());
  }
  const status=await exercise({...fixture(t,'28'),...kits},steps());
  assert.equal(status.compute?.usedCpuMicros,charged);
});

if(enabled)test('T07 T14 interrupting the in-flight Pi command settles usage and discards pending writes',async t=>{
  const practice={...fixture(t,'unused'),...kits};
  const {root}=practice;
  const {approval}=await previewCheck('flash',practice,root);
  const controller=new AbortController();
  let timer:NodeJS.Timeout|undefined,running=false;
  t.after(()=>clearInterval(timer));
  const result=await simulateCheck(root,'flash',approval,controller.signal,async(_url,init)=>{
    const {model}=JSON.parse(String(init?.body));
    timer=setInterval(()=>{
      if(commandStatus(root,approval).compute?.running===1){
        clearInterval(timer);
        running=true;
        controller.abort();
      }
    },20);
    return stream(model,false,python('import time\nopen("work/staged","w").write("unfinished")\ntime.sleep(30)',
      {resources:maximum,writes:[{path:'work/staged'}]}),1);
  },practice);
  clearInterval(timer);
  assert.ok(running);
  assert.equal(result.requests,1);
  assert.equal(result.cleanup,'released');
  assert.equal(result.outcome,'cancelled');
  assert.equal(result.pending+result.heldMicros,0);
  const evaluation=new Evaluation(result.database,{readOnly:true});
  const book=new Ledger(result.database,Date.now,true);
  try{
    const report=evaluation.report(result.trialId);
    assert.ok(!report.blind && report.jobId);
    const effects=book.effects(report.jobId).filter(e=>e.kind==='run_command');
    assert.equal(effects.length,1);
    const command=effects[0]!;
    assert.equal(command.work?.commit,undefined);
    assert.equal(command.compute?.stage,'settled');
    assert.equal(command.compute.reading.reason,'cancelled');
    const usage=book.computeUsage(report.jobId)!;
    assert.equal(usage.usedCpuMicros,command.compute.reading.cpuMicros);
    assert.equal(usage.active+usage.heldCpuSeconds+usage.heldMemoryBytes,0);
    assert.ok(book.resources(report.jobId).every(r=>r.state==='released'));
  } finally {book.close();evaluation.close();}
  assert.deepEqual(readdirSync(join(root,'check-'+approval)).filter(f=>f.startsWith('workspace-')),[]);
});
