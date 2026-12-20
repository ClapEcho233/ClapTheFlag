import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {isDeepStrictEqual} from 'node:util';
import {workLimits} from './work-policy.js';
import {guardianPaths} from './workspace.js';
import type {ComputePlan} from './compute.js';

const names=['misc','scientific'] as const;
export type PythonKit=(typeof names)[number];
export function kitNames(raw:unknown):PythonKit[] {
  if (!Array.isArray(raw) || Object.getPrototypeOf(raw)!==Array.prototype || raw.length>names.length ||
      Reflect.ownKeys(raw).length!==raw.length+1) throw new Error('Invalid Python kits');
  const found=new Set<PythonKit>();
  for (let i=0;i<raw.length;i++) {
    const k=Object.getOwnPropertyDescriptor(raw,i)?.value;
    if (!names.includes(k) || found.has(k)) throw new Error('Invalid Python kit');
    found.add(k);
  }
  return names.filter(k=>found.has(k));
}

const MiB=1<<20;
// The optional Python profile covers one serialized 900-second trial.
// Standard-library commands keep their original lower ceiling.
const compute:ComputePlan=Object.freeze({cpuSeconds:4,memoryBytes:128*MiB,maxCpuSeconds:8,maxMemoryBytes:256*MiB,totalCpuSeconds:900});
// An explicit legacy default keeps the original policy and approval bytes.
export function kitMemory(raw:unknown,enabled:boolean) {
  if(!enabled || typeof raw!=='number' || !Number.isSafeInteger(raw) ||
      raw<compute.memoryBytes/MiB || raw>compute.maxMemoryBytes/MiB)
    throw new Error('Invalid kitMemoryMiB');
  return raw===compute.memoryBytes/MiB?undefined:raw;
}
const root=fileURLToPath(new URL('../../../',import.meta.url));
type Lock={id:string;versions:Record<'runtime'|PythonKit,string>;hashes:Record<'runtime'|PythonKit,string>};
function kitTarget(){
  if (process.platform==='linux' && process.arch==='x64')
    return {file:'python-kits.linux-x86_64.lock.json',platform:'linux-x86_64',runtime:'3.13.5',backend:'bubblewrap'} as const;
  if (process.platform==='darwin' && process.arch==='arm64')
    return {file:'python-kits.lock.json',platform:'macos-arm64',runtime:'3.13.12',backend:'Seatbelt'} as const;
  throw new Error('Python kits require Linux x86-64 or macOS arm64');
}
export function kitPolicy(enabled:readonly PythonKit[],memoryMiB=compute.memoryBytes/MiB){
  const initial=kitNames(enabled);
  const kitMemoryMiB=kitMemory(memoryMiB,initial.length>0);
  const target=kitTarget();
  const source=join(root,'scripts',target.file);
  const st=lstatSync(source);
  if(!st.isFile() || st.nlink!==1 || st.mode&0o022 || st.size>65536)throw new Error('Invalid Python kit manifest');
  const bytes=readFileSync(source);
  const lock=JSON.parse(bytes.toString('utf8')) as Lock;
  const expected=target.platform+'-cp'+target.runtime.replaceAll('.','')+'-pillow'+lock.versions.misc+'-numpy'+lock.versions.scientific;
  if (lock.id!==expected || lock.versions.runtime!==target.runtime || !['runtime' as const,...names].every(k=>
      /^[0-9]+\.[0-9]+\.[0-9]+$/.test(lock.versions[k]) && /^[a-f0-9]{64}$/.test(lock.hashes[k]) &&
      !/^0+$/.test(lock.hashes[k])))throw new Error('Invalid Python kit lock');
  const {id,versions,hashes}=lock;
  return {id,versions,hashes,initial,manifest:createHash('sha256').update(bytes).digest('hex'),
    ...(kitMemoryMiB && {kitMemoryMiB}),
    compute:kitMemoryMiB?Object.freeze({...compute,memoryBytes:kitMemoryMiB*MiB}):compute,
    wallSeconds:12,selection:'per-command',backend:target.backend,offline:true,processes:1} as const;
}
export type KitPolicy=ReturnType<typeof kitPolicy>;
export type KitMount={root:string;hashes:Lock['hashes'];use:PythonKit[]};
export function kitMemoryNote(policy:KitPolicy){
  return policy.backend==='bubblewrap' && policy.initial.length===2?
    'Linux 下同时使用 Pillow 和 NumPy 时，128 MiB 可能不足以运行 numpy.linalg.solve。可单选 scientific 或显式申请 256 MiB。':undefined;
}

export function assertKits(policy:KitPolicy) {
  if (!isDeepStrictEqual(policy,kitPolicy(policy.initial,policy.kitMemoryMiB))) throw new Error('Python environment changed');
}
export function selectKits(policy:KitPolicy,command:string,args:Record<string,unknown>) {
  if (command!=='python3' && Object.hasOwn(args,'libraries')) throw new Error('Python commands only');
  const use=command!=='python3'?[]:Object.hasOwn(args,'libraries')?kitNames(args.libraries):policy.initial;
  if (use.some(k=>!policy.initial.includes(k))) throw new Error('Unavailable library');
  return use;
}
export function kitResources(policy:Pick<KitPolicy,'compute'>,use:PythonKit[]):ComputePlan {
  if(use.length)return policy.compute;
  const cpu=workLimits.cpuSeconds,memory=workLimits.memoryMiB*MiB;
  return {cpuSeconds:cpu,maxCpuSeconds:cpu,memoryBytes:memory,maxMemoryBytes:memory,totalCpuSeconds:policy.compute.totalCpuSeconds};
}
export function mountKits(policy:KitPolicy,use:PythonKit[]):KitMount {
  assertKits(policy);
  if(!use.length || !isDeepStrictEqual(use,kitNames(use)) || use.some(x=>!policy.initial.includes(x)))
    throw new Error('Invalid Python kit selection');
  const path=join(root,'data','python-kits',policy.id);
  const st=lstatSync(path);
  if (realpathSync(path)!==path || !st.isDirectory() || st.uid!==process.getuid?.() || (st.mode&0o7777)!==0o555)
    throw new Error('Missing or untrusted Python kits');
  return {root:path,hashes:policy.hashes,use};
}

// Run only fixed synthetic work under the same guardian as real commands.
// The host Python process never imports a wheel. No selected task is needed.
const probe=String.raw`
import sys,json
sys.path.insert(0,'.')
import guardian as g
for case in json.load(sys.stdin):
    work=dict(files={},writes=[],resources=case['resources'])
    if 'kits' in case:
        work['kits']=case['kits']
    r=g.compute(b'',dict(command='python3',code=case['code']),work=work)
    if r.get('exit')!=0 or r.get('reason') or r.get('output')!='verified\n' or not r.get('compute'):
        selection=work.get('kits',{}).get('use',[])
        raise RuntimeError(f"Python kit probe failed for {selection}: exit={r.get('exit')}, reason={r.get('reason')}")
print('ok')
`;
export function verifyKits(policy:KitPolicy) {
  const combos=policy.initial.map(k=>[k]);
  if (policy.initial.length>1) combos.push(policy.initial);
  // The Linux baseline uses the same pinned system Python with no wheel mounts.
  if (policy.backend==='bubblewrap') combos.unshift([]);
  const cases=combos.map(use=>{
    const {cpuSeconds,memoryBytes}=kitResources(policy,use);
    const code=[
      "import sys,io,importlib.util as tools",
      "assert '.'.join(map(str,sys.version_info[:3]))=="+JSON.stringify(policy.versions.runtime),
      ...(policy.backend==='bubblewrap'?[
        "import resource",
        "assert resource.getrlimit(resource.RLIMIT_CPU)==("+cpuSeconds+",)*2",
        "assert resource.getrlimit(resource.RLIMIT_AS)==("+memoryBytes+",)*2",
      ]:[]),
      use.includes('misc')?
        "import PIL\nfrom PIL import Image\nassert PIL.__version__=="+JSON.stringify(policy.versions.misc)+
        "\nb=io.BytesIO()\nImage.new('RGB',(2,2),(5,6,7)).save(b,'PNG')\nim=Image.open(b)\nassert im.getpixel((0,0))==(5,6,7)":
        "assert tools.find_spec('PIL') is None",
      use.includes('scientific')?
        "import numpy as np\nassert np.__version__=="+JSON.stringify(policy.versions.scientific)+
        "\nassert (np.array([1,2,3])@np.array([5,6,7]))==38\nassert np.allclose(np.fft.fft([1,0,1,0]),[2,0,2,0])":
        "assert tools.find_spec('numpy') is None",
      // OpenBLAS may reserve more address space for solve than remains
      // after loading Pillow. Never raise the requested limit in a probe.
      policy.backend==='bubblewrap' && use.includes('scientific') &&
        (use.length===1 || memoryBytes===policy.compute.maxMemoryBytes)?
        "assert np.allclose(np.linalg.solve([[2.,1.],[1.,2.]],[4.,5.]),[1.,2.])":"",
      use.length===2?"assert int(np.asarray(im).sum())==72":"",
      policy.backend==='bubblewrap' && use.length===2?
        "x=np.asarray(im,dtype=np.int64)[:,:,0]\nassert np.all(x@x==50)":"",
      "print('verified')"
    ].join('\n');
    return {...(use.length && {kits:mountKits(policy,use)}),code,resources:{cpuSeconds,memoryBytes}};
  });
  const proof=execFileSync('/usr/bin/python3',['-IBS','-c',probe],{cwd:join(root,'scripts/isolation'),
    env:{PATH:'/usr/bin:/bin',HOME:'/nonexistent',...guardianPaths()},input:JSON.stringify(cases),timeout:45000,encoding:'utf8',stdio:['pipe','pipe','pipe']});
  if(proof.trim()!=='ok')throw new Error('Unverified Python kits');
}
