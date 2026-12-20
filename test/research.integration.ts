import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdirSync,mkdtempSync,readdirSync,realpathSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test,type TestContext} from 'node:test';
import {benchRecipe,type BenchRecipe} from '../src/experiment/bench.js';
import {stream} from '../src/experiment/rehearse.js';
import {simulateCheck} from '../src/provider/check.js';
import {commandStatus} from '../src/provider/command.js';
import {environmentOption,freezePractice,previewCheck,profile,teamOption,type Practice,type ProviderTeam} from '../src/provider/plan.js';
import {researchNames,researchPolicy,assertResearch,selectResearch,type ResearchPack} from '../src/runtime/research.js';
import type {ComputeRecord} from '../src/runtime/compute.js';
import {Ledger} from '../src/runtime/ledger.js';
import {Evaluation} from '../src/evaluation.js';

const enabled=process.env.CTF_TEST_RESEARCH==='1' && process.platform==='linux' && process.arch==='x64';
const limits={cpuSeconds:8,memoryBytes:256<<20};
const whole={...limits,maxCpuSeconds:8,maxMemoryBytes:256<<20,totalCpuSeconds:900};
const sample='sky,4\nwater,3\n';
function fixture(t:TestContext,expected:string) {
  const root=realpathSync(mkdtempSync(join(tmpdir(),'research-pi-')));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const directory='data-records',dir=join(root,directory);
  mkdirSync(join(dir,'private'),{recursive:true});
  const sha=(s:string)=>createHash('sha256').update(s).digest('hex');
  writeFileSync(join(dir,'measurements.csv'),sample);
  writeFileSync(join(dir,'task.json'),JSON.stringify({id:'paint-samples',source:'synthetic',
    prompt:'Calculate a small value using the requested tools.',origin:'local',index:'fixture',category:'practice',
    asset:'measurements.csv',sha256:sha(sample)}));
  writeFileSync(join(dir,'private','expected.sha256'),sha(expected),{mode:0o400});
  return {root,directory,capMicros:1_000_000};
}

test('T25 research grants are explicit, canonical and absent by default',t=>{
  const args=['--public','sample','--research-packs=web,pwn'];
  assert.deepEqual(environmentOption(args),{researchPacks:['development','linux','pwn','web']});
  assert.deepEqual(args,['--public','sample']);
  assert.equal(environmentOption(args),undefined);
  assert.deepEqual(researchNames(['linux','development']),['development','linux']);
  for(const names of [['web','web'],['external'],[null],{},undefined])assert.throws(()=>researchNames(names));
  assert.throws(()=>environmentOption(['--research-packs=']));
  assert.throws(()=>selectResearch(undefined,{command:'shell'}));
  const paired:BenchRecipe={dataset:'Contest-CTF',route:'raccoon',settings:['collaboration'],paired:true,
    capMicros:4000000,totalMicros:8000000,expires:Date.now()+3600000,minIntervalMs:6100,maxSubmissions:3,
    allowCompaction:true,windowCut:true,pageFirst:true,privateWork:true,sharePublished:true,solverRotation:'once'};
  assert.deepEqual(benchRecipe({...paired,researchPacks:[]}),benchRecipe(paired));
  assert.deepEqual(benchRecipe({...paired,researchPacks:['web','misc']}).researchPacks,['linux','misc','web']);
  assert.throws(()=>benchRecipe({...paired,researchPacks:['linux'],privateWork:false}));
  const task=fixture(t,'7');
  const off=profile('flash',task);
  assert.deepEqual(profile('flash',{...task,researchPacks:[]}).preview,off.preview);
  assert.equal(off.preview.research,undefined);
  assert.equal(off.preview.tools.includes('list_files'),false);
  assert.doesNotMatch(JSON.stringify(off.body),/researchPacks|"packs"|"shell"/);
  if(process.platform!=='linux' || process.arch!=='x64')assert.throws(()=>researchPolicy(['linux']));
});

type Step={name:string;args:object};
type Budget=NonNullable<ReturnType<Ledger['computeUsage']>>;
type Reply={result:string;exit:number|null;reason:string|null;compute:{record:ComputeRecord;budget:Budget};
  id:string;paused:{session:string}[];work:{publication:string;reason?:string;changes:{path:string;version:string}[]}};
type Script=Generator<Step,void,Reply>;
const write=(file:string,text:string):Step=>({name:'write_file',args:{path:'work/'+file,text}});
const shell=(packs:readonly ResearchPack[],code:string,extra:object={}):Step=>({name:'run_command',args:{command:'shell',packs,code,...extra}});
const submit=(candidate:string):Step=>({name:'ctf_submit',args:{candidate}});
const list:Step={name:'list_files',args:{}};
const read=(file:string):Step=>({name:'read_file',args:{path:'work/'+file}});
const outputs=(...paths:string[])=>({writes:paths.map(name=>({path:'work/'+name}))});
function settled(r:Reply,resources=limits) {
  assert.ok(r.compute,JSON.stringify({exit:r.exit,reason:r.reason}));
  assert.equal(r.compute.record.stage,'settled');
  const {record,budget}=r.compute;
  assert.deepEqual(record.effective,resources);
  assert.ok(record.reading.cpuMicros>0 && record.reading.peakBytes>0);
  assert.equal(record.reading.exit,r.exit);
  assert.equal(record.reading.reason,r.reason);
  assert.equal(budget.active+budget.heldCpuSeconds+budget.heldMemoryBytes,0);
  assert.equal(budget.remainingCpuMicros,900_000_000-budget.usedCpuMicros);
  assert.equal(r.exit,0,r.result.slice(-360));
  assert.equal(r.reason,null);
  return r.result.trim();
}

// Each command is requested via Pi. The assertions consume the next wire
// message, after tool execution, version commit, metering and filtering.
async function exercise(t:TestContext,practice:Practice & {root:string},packs:readonly ResearchPack[],script:Script){
  const {root}=practice;
  const preview=await previewCheck('flash',practice,root);
  const grant=preview.research;
  assert.ok(grant);
  assert.deepEqual(grant.initial,researchNames(packs));
  assert.equal(preview.workspaceNetwork,false);
  assert.equal(grant.network,false);
  assert.equal(grant.wallSeconds,12);
  assert.equal(grant.maxProcesses,4);
  assert.equal(grant.maxStages,64);
  assert.equal(grant.temporaryBytes,8<<20);
  assert.equal(grant.privateLoopback,packs.includes('web'));
  assert.equal(grant.persistentServices,false);
  assert.deepEqual(grant.compute,whole);
  assert.match(grant.manifest,/^[a-f0-9]{64}$/);
  assert.match(grant.pythonManifest,/^[a-f0-9]{64}$/);
  for(const role of preview.team?.roles??[])assert.equal(role.tools.includes('run_command'),role.purpose==='main');
  let n=0,failure:unknown,used=0,commands=0;
  const result=await simulateCheck(root,'flash',preview.approval,AbortSignal.timeout(120000),async(_url,init)=>{
    try{
      const wire=String(init?.body);
      assert.doesNotMatch(wire,/\/data\/(research|python)-|CTF_BWRAP|synthetic-auth-sentinel|expected\.sha256/);
      const body=JSON.parse(wire);
      const command=body.tools.find((t:{function:{name:string}})=>t.function.name==='run_command')?.function;
      assert.ok(command?.parameters.properties.packs && command.parameters.properties.resources);
      assert.match(command.description,/shell.*packs.*8 CPU.*256 MiB.*12 秒/);
      const last=body.messages.findLast((m:{role:string})=>m.role==='tool');
      const response:Reply|undefined=last && JSON.parse(last.content);
      if(response?.compute?.record.stage==='settled'){
        commands++;
        used+=response.compute.record.reading.cpuMicros;
        assert.equal(response.compute.budget.usedCpuMicros,used);
      }
      const step=script.next(response!);
      assert.ok(!step.done && n<32,'Unexpected request after final submission');
      return stream(body.model,false,step.value,++n);
    }catch(e){failure=e;throw e;}
  },practice);
  if(failure)throw failure;
  assert.ok(result.ok,JSON.stringify({reason:result.reason,requests:n,commands:result.commands}));
  assert.equal(result.requests,n);
  assert.equal(result.network,false);
  assert.equal(result.pending+result.heldMicros,0);
  assert.equal(result.cleanup,'released');
  const s=commandStatus(root,preview.approval);
  assert.ok(s.accepted && s.independent && s.compute && commands>0);
  assert.equal(s.compute.settled,commands);
  assert.equal(s.compute.usedCpuMicros,used);
  assert.equal(s.compute.active+s.compute.running,0);
  assert.deepEqual(s.compute.plan,whole);
  assert.deepEqual(readdirSync(join(root,'check-'+preview.approval)).filter(f=>f.startsWith('workspace-')),[]);
  t.diagnostic('settled commands '+commands+', CPU microseconds '+used);
}

if(enabled)test('T07 T25 T31 research Linux pipes, versioned scripts, old Python and grants',async t=>{
  const base=fixture(t,'a,b');
  const researchPacks=['linux'] as const;
  const env=environmentOption(['--research-packs=linux','--python-kits=misc','--kit-memory-mib=256']);
  assert.ok(env);
  const frozen=await freezePractice(base.root,'flash',base.capMicros,false,[],undefined,undefined,undefined,false,env);
  assert.equal(frozen.sent,0);
  assert.ok(frozen.research);
  assert.deepEqual(frozen.research.initial,researchPacks);
  assert.throws(()=>assertResearch({...frozen.research!,manifest:'0'.repeat(64)}),/changed/);
  assert.throws(()=>assertResearch({...frozen.research!,pythonManifest:'0'.repeat(64)}),/changed/);
  assert.throws(()=>selectResearch(frozen.research,{command:'shell',packs:['web']}));
  assert.throws(()=>selectResearch(frozen.research,{command:'python3',packs:[]}));
  assert.throws(()=>selectResearch(frozen.research,{command:'shell',libraries:[]}));
  assert.throws(()=>profile('flash',{...base,...env,egress:{mode:'prompt-only'}}),/Prompt-only/);
  const practice={...base,...env,policyId:frozen.id};
  await assert.rejects(previewCheck('flash',{...practice,researchPacks:['web']},base.root),/changed policy/);
  function* steps():Script{
    const info=JSON.parse((yield list).result);
    assert.deepEqual(info.research.packs,['linux']);
    assert.equal(info.research.privateLoopback,false);
    assert.equal(info.research.tools.web,undefined);
    assert.deepEqual(info.compute.plan,whole);
    for(const resources of [{cpuSeconds:9},{memoryBytes:(256<<20)+1}]){
      const reject=yield shell([], 'printf rejected',{resources});
      assert.equal(reject.reason,'resource_limit');
      assert.equal(reject.compute.record.stage,'rejected');
    }
    const wrote=yield write('sort.sh',"printf 'b\\na\\n' | sort > work/items && cat work/items");
    const version=wrote.work.changes[0]!.version;
    const script={command:'shell',script:'work/sort.sh',...outputs('items')};
    const stale=yield {name:'run_command',args:{...script,version:'missing'}};
    assert.equal(stale.reason,'script_version');
    const ran=yield {name:'run_command',args:{...script,version}};
    assert.equal(settled(ran),'a\nb');
    assert.equal(ran.work.publication,'committed');
    assert.equal(JSON.parse((yield read('items')).result).text,'a\nb\n');
    const legacy=yield {name:'run_command',args:{command:'python3',libraries:[],code:'print(6*7)'}};
    assert.equal(settled(legacy,{cpuSeconds:2,memoryBytes:64<<20}),'42');
    const kit=yield {name:'run_command',args:{command:'python3',code:'from PIL import Image\nprint(Image.new("L",(3,4)).height)'}};
    assert.equal(settled(kit,{cpuSeconds:4,memoryBytes:256<<20}),'4');
    const overflow=yield shell([],"python3 -c 'f=open(\"work/items\",\"wb\"); f.truncate(65537); f.close(); print(42)'",
      {writes:[{path:'work/items',version:ran.work.changes[0]!.version}]});
    assert.equal(settled(overflow),'42');
    assert.equal(overflow.work.publication,'not_committed');
    assert.equal(overflow.work.reason,'file_limit');
    const again=yield shell([], 'cat < work/items');
    const result=settled(again).split('\n').join(',');
    assert.equal(result,'a,b');
    t.diagnostic('Linux sorted file '+result);
    yield submit(result);
  }
  await exercise(t,practice,researchPacks,steps());
});

if(enabled)test('T06 T07 T25 research Development compiles linked modules and runs JavaScript',async t=>{
  const packs=['development'] as const;
  function* steps():Script {
    yield write('math.c','int times(int a,int b){return a*b;}\n');
    yield write('main.c','#include <stdio.h>\nint times(int,int);\nint main(void){printf("%d\\n",times(6,7));return 0;}\n');
    const command='cc work/main.c work/math.c -o /tmp/total && /tmp/total';
    const first=settled(yield shell(packs,command+" && duk -e 'print(3*4)'"));
    assert.equal(first,'42\n12');
    const second=settled(yield shell(packs,command));
    assert.equal(second,'42');
    t.diagnostic('Development C module '+second+', JavaScript 12');
    yield submit(second);
  }
  await exercise(t,{...fixture(t,'42'),researchPacks:packs},packs,steps());
});

const app=[
  'from http.server import BaseHTTPRequestHandler, HTTPServer',
  'class Page(BaseHTTPRequestHandler):',
  '    def do_GET(self):',
  '        data=b"<html><body><b>Measure</b> 24</body></html>"',
  '        self.send_response(200)',
  '        self.send_header("Content-Type","text/html")',
  '        self.send_header("Content-Length",str(len(data)))',
  '        self.end_headers()',
  '        self.wfile.write(data)',
  '    def log_message(self,*args): pass',
  'with HTTPServer(("127.0.0.1",8088),Page) as app:',
  '    app.timeout=4',
  '    app.handle_request()',
].join('\n');
if(enabled)test('T06 T14 T25 research Web renders a temporary application through its own text browser',async t=>{
  const packs=['web'] as const;
  function* steps():Script {
    yield write('app.py',app);
    const page=settled(yield shell(packs,'python3 work/app.py & sleep 0.3; links -dump http://127.0.0.1:8088/; wait'));
    assert.match(page,/Measure\s+24/);
    assert.doesNotMatch(page,/<html>|<b>/);
    const end=settled(yield shell(packs,"python3 -c 'import socket; s=socket.socket(); s.settimeout(1); assert s.connect_ex((\"127.0.0.1\",8088))!=0; print(\"closed\")'"));
    assert.equal(end,'closed');
    t.diagnostic('Web Measure 24 rendered, service closed');
    yield submit(page.match(/\b24\b/)![0]);
  }
  await exercise(t,{...fixture(t,'24'),researchPacks:packs},packs,steps());
});

if(enabled)test('T06 T25 research RE reads sections of its own ELF and inspects source without running it',async t=>{
  const packs=['development','re'] as const;
  function* steps():Script {
    yield write('self.c','int main(void){return 0;}\n');
    yield write('source.py','def blend(x,y):\n    return x+y\nlevel=blend(11,12)\nlevel+=1\nraise RuntimeError("do not run past the breakpoint")\n');
    const output=settled(yield shell(packs,'cc work/self.c -o /tmp/sample && elfinfo /tmp/sample && sourceinfo work/source.py'));
    assert.match(output,/ELF64 little x86_64 type=.*segments=[1-9]\d* sections=[1-9]\d*/);
    assert.match(output,/section ['"]\.text['"]/);
    assert.match(output,/function blend line=1 positional=2/);
    const source=settled(yield shell(['re'],"python3 -m pdb -c 'break 4' -c continue -c 'p (\"blend\",level)' -c quit work/source.py"));
    assert.match(source,/\('blend', 23\)/);
    t.diagnostic('RE ELF64 .text, function blend with 2 arguments, source line 4 level 23');
    yield submit(output.match(/positional=(\d+)/)![1]!);
  }
  await exercise(t,{...fixture(t,'2'),researchPacks:packs},packs,steps());
});

if(enabled)test('T06 T25 research Pwn runs a self-written arithmetic program and debugs local source',async t=>{
  const packs=['pwn'] as const;
  function* steps():Script {
    yield write('local.c','#include <stdio.h>\nint main(void){printf("%d\\n",11+12);return 0;}\n');
    const total=settled(yield shell(packs,'cc-run work/local.c'));
    assert.equal(total,'23');
    yield write('arithmetic.py','value=17+25\nvalue+=1\nprint(value)\n');
    const compiled=settled(yield shell(packs,
      "python3 -c 'import py_compile; py_compile.compile(\"work/arithmetic.py\",cfile=\"/tmp/arith.pyc\",doraise=True)' && python3 /tmp/arith.pyc"));
    assert.equal(compiled,'43');
    const debug=settled(yield shell(packs,"python3 -m pdb -c 'break 2' -c continue -c 'p (\"observed\",value)' -c quit work/arithmetic.py"));
    assert.match(debug,/\('observed', 42\)/);
    t.diagnostic('Pwn C sum 23, local bytecode output 43, same Python source before increment 42');
    yield submit(debug.match(/\b42\b/)![0]);
  }
  await exercise(t,{...fixture(t,'42'),researchPacks:packs},packs,steps());
});

if(enabled)test('T06 T25 research Crypto performs ordinary symbolic algebra, integer arithmetic and linear algebra',async t=>{
  const packs=['crypto'] as const;
  function* steps():Script {
    yield write('maths.py',[
      'from sympy import Matrix, symbols, simplify, gcd',
      'x=symbols("x")',
      'print(simplify((x+3)**2-(x*x+9)),gcd(36,60),Matrix([[1,2],[3,5]]).det())',
    ].join('\n'));
    const result=settled(yield shell(packs,'python3 work/maths.py'));
    assert.equal(result,'6*x 12 -1');
    t.diagnostic('Crypto symbolic term, gcd and determinant '+result);
    yield submit(result);
  }
  await exercise(t,{...fixture(t,'6*x 12 -1'),researchPacks:packs},packs,steps());
});

const media=[
  'import io,struct,wave,av',
  'from PIL import Image',
  'png=io.BytesIO()',
  'Image.new("RGB",(8,8),"red").save(png,"PNG")',
  'im=Image.open(png)',
  'assert im.getpixel((0,0))==(255,0,0)',
  'audio=io.BytesIO()',
  'with wave.open(audio,"wb") as f:',
  '    f.setparams((1,2,8000,0,"NONE","not compressed"))',
  '    f.writeframes(struct.pack("<3h",2,4,6))',
  'audio.seek(0)',
  'with wave.open(audio,"rb") as f:',
  '    samples=struct.unpack("<3h",f.readframes(3))',
  'video=io.BytesIO()',
  'picture=av.VideoFrame.from_image(im).reformat(format="bgr0",threads=1)',
  'with av.open(video,"w",format="avi") as out:',
  '    track=out.add_stream("ffv1",rate=1)',
  '    track.cctx.width=track.cctx.height=8',
  '    track.cctx.pix_fmt="bgr0"',
  '    track.cctx.thread_count=1',
  '    for packet in track.encode(picture): out.mux(packet)',
  '    for packet in track.encode(): out.mux(packet)',
  'video.seek(0)',
  'with av.open(video) as source:',
  '    source.streams.video[0].cctx.thread_count=1',
  '    frame=next(source.decode(video=0))',
  '    rgb=frame.reformat(format="rgb24",threads=1)',
  '    assert bytes(rgb.planes[0])[:3]==bytes([255,0,0])',
  '    print("PNG",im.width,"PCM",sum(samples),"AVI",source.streams.video[0].cctx.name,frame.width,frame.height)',
].join('\n');
const papers=[
  'import io',
  'from pypdf import PdfWriter,PdfReader',
  'from openpyxl import Workbook,load_workbook',
  'pdf=io.BytesIO()',
  'doc=PdfWriter()',
  'doc.add_blank_page(64,48)',
  'doc.write(pdf)',
  'pdf.seek(0)',
  'width=int(PdfReader(pdf).pages[0].mediabox.width)',
  'sheet=Workbook()',
  'sheet.active["A1"]=width+1',
  'sheet.save("/tmp/table.xlsx")',
  'print("PDF",width,"XLSX",load_workbook("/tmp/table.xlsx").active["A1"].value)',
].join('\n');
if(enabled)test('T06 T25 research Misc round trips pixels, PCM samples, video, document and table',async t=>{
  const packs=['misc'] as const;
  function* steps():Script {
    yield write('media.py',media);
    const frame=settled(yield shell(packs,'python3 work/media.py'));
    assert.equal(frame,'PNG 8 PCM 12 AVI ffv1 8 8');
    yield write('papers.py',papers);
    const doc=settled(yield shell(packs,'python3 work/papers.py'));
    assert.equal(doc,'PDF 64 XLSX 65');
    t.diagnostic('Misc '+frame+' '+doc);
    yield submit(doc.split(' ').at(-1)!);
  }
  await exercise(t,{...fixture(t,'65'),researchPacks:packs},packs,steps());
});

if(enabled)test('T06 T25 research Forensics reads a synthetic FAT image and totals its local log',async t=>{
  const packs=['forensics'] as const;
  function* steps():Script {
    const extract='mformat -i /tmp/disk.img -C -f 1440 :: && mcopy -i /tmp/disk.img input ::TRACE.CSV && '+
      'mdir -i /tmp/disk.img :: && mtype -i /tmp/disk.img ::TRACE.CSV > work/recovered.csv';
    // The image and extracted bytes stay inside the workspace. The next
    // command reopens the committed file without model transcription.
    const file=yield shell(packs,extract,outputs('recovered.csv'));
    assert.match(settled(file),/TRACE\s+CSV/i);
    assert.equal(file.work.publication,'committed');
    assert.equal(file.work.changes[0]?.path,'work/recovered.csv');
    assert.equal(JSON.parse((yield read('recovered.csv')).result).text,sample);
    yield write('events.py',[
      'import csv,sqlite3',
      'db=sqlite3.connect(":memory:")',
      'db.execute("create table log(name text,n int)")',
      'with open("work/recovered.csv") as f: db.executemany("insert into log values(?,?)",csv.reader(f))',
      'print(*db.execute("select count(*),sum(n) from log").fetchone())',
    ].join('\n'));
    const total=settled(yield shell(packs,'python3 work/events.py'));
    assert.equal(total,'2 7');
    t.diagnostic('Forensics FAT TRACE.CSV, 2 records, sum 7');
    yield submit(total);
  }
  await exercise(t,{...fixture(t,'2 7'),researchPacks:packs},packs,steps());
});

if(enabled)test('T06 T25 research Scientific transforms a table and persists a numerical chart',async t=>{
  const packs=['scientific'] as const;
  function* steps():Script {
    yield write('chart.py',[
      'import numpy as np,petl as etl,pygal',
      'import xml.etree.ElementTree as ET',
      'table=etl.wrap([["key","n"],["a",1],["a",2],["b",8]])',
      'grouped=etl.aggregate(table,"key",sum,"n")',
      'values=np.asarray([row[1] for row in etl.data(grouped)],dtype=int)',
      'assert list(values)==[3,8]',
      'plot=pygal.Bar(js=[])',
      'plot.add("totals",values.tolist())',
      'svg=plot.render()',
      'assert ET.fromstring(svg).tag.endswith("svg") and b"totals" in svg',
      'with open("work/chart.svg","wb") as f: f.write(svg)',
      'print("SVG",len(values),int(values@values))',
    ].join('\n'));
    const chart=yield shell(packs,'python3 work/chart.py',outputs('chart.svg'));
    const score=settled(chart);
    assert.equal(score,'SVG 2 73');
    assert.equal(chart.work.publication,'committed');
    const check=settled(yield shell([], 'head -c 500 work/chart.svg'));
    assert.match(check,/<svg\b/);
    t.diagnostic('Scientific 2 grouped rows, squared norm 73, SVG read back from work');
    yield submit(score.split(' ').at(-1)!);
  }
  await exercise(t,{...fixture(t,'73'),researchPacks:packs},packs,steps());
});

if(enabled)test('T07 T25 T31 research private Solvers combine packs with one compute account and no shared files',async t=>{
  const packs=['misc','scientific','development'] as const;
  const config:ProviderTeam={cleanRoomRetries:0,options:{
    management:true,pages:false,planning:false,independent:false,solvers:1,requests:1,maxBranches:2,
    reviewMicros:900000,reviewSec:300,handoffSec:5,storageBytes:1_000_000,
    privateWork:true,researchPacks:[...packs],
  }};
  const team=teamOption(['--team='+JSON.stringify(config)]);
  assert.ok(team);
  const task=fixture(t,'24');
  const frozen=await freezePractice(task.root,'flash',task.capMicros,false,[],undefined,team);
  assert.equal(frozen.sent,0);
  assert.equal(frozen.pythonKits,undefined);
  assert.deepEqual(frozen.research?.initial,researchNames(packs));
  const practice={...task,team,policyId:frozen.id};
  assert.throws(()=>profile('flash',{...practice,researchPacks:['web']}),/permission/);
  function* steps():Script {
    const first=yield shell(['misc','scientific'],
      "python3 -c 'from PIL import Image; import numpy as np; print(np.asarray(Image.new(\"L\",(2,3),4)).sum())' > work/value",outputs('value'));
    assert.equal(settled(first),'');
    assert.equal(first.work.publication,'committed');
    const checkpoint=yield {name:'explore',args:{op:'checkpoint'}};
    yield {name:'explore',args:{op:'fork',checkpoint:checkpoint.id}};
    const info=JSON.parse((yield list).result);
    assert.deepEqual(info.files,[]);
    assert.equal(info.compute.usedCpuMicros,first.compute.budget.usedCpuMicros);
    assert.deepEqual(info.research.packs,researchNames(packs));
    const own=yield shell(['development'],"duk -e 'print(12*2)'");
    assert.equal(settled(own),'24');
    const branches=yield {name:'explore',args:{op:'list'}};
    yield {name:'explore',args:{op:'return',session:branches.paused[0]!.session}};
    const resumed=JSON.parse((yield list).result);
    assert.equal(resumed.files[0].path,'work/value');
    assert.equal(resumed.compute.usedCpuMicros,own.compute.budget.usedCpuMicros);
    const previous=settled(yield shell([], 'cat work/value'));
    assert.equal(previous,'24');
    yield submit(previous);
  }
  await exercise(t,practice,packs,steps());
});

if(enabled)test('T07 T14 research cancellation reaps the shell and publishes no pending file',async t=>{
  const practice={...fixture(t,'unused'),researchPacks:['linux'] as const};
  const {root}=practice;
  const {approval}=await previewCheck('flash',practice,root);
  const controller=new AbortController();
  let timer:NodeJS.Timeout|undefined,running=false;
  t.after(()=>clearInterval(timer));
  const result=await simulateCheck(root,'flash',approval,AbortSignal.any([controller.signal,AbortSignal.timeout(60000)]),async(_url,init)=>{
    const {model}=JSON.parse(String(init?.body));
    timer=setInterval(()=>{
      if(commandStatus(root,approval).compute?.running===1){
        clearInterval(timer);
        running=true;
        controller.abort();
      }
    },20);
    return stream(model,false,shell([], 'printf pending > work/staged; sleep 10',outputs('staged')),1);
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
    const actions=book.effects(report.jobId).filter(e=>e.kind==='run_command');
    assert.equal(actions.length,1);
    const command=actions[0]!;
    assert.equal(command.work?.commit,undefined);
    assert.equal(command.compute?.stage,'settled');
    assert.equal(command.compute.reading.reason,'cancelled');
    const usage=book.computeUsage(report.jobId)!;
    assert.equal(usage.usedCpuMicros,command.compute.reading.cpuMicros);
    assert.equal(usage.active+usage.heldCpuSeconds+usage.heldMemoryBytes,0);
    assert.ok(book.resources(report.jobId).every(r=>r.state==='released'));
  }finally{book.close();evaluation.close();}
  assert.deepEqual(readdirSync(join(root,'check-'+approval)).filter(f=>f.startsWith('workspace-')),[]);
});
