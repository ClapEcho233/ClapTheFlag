import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {isDeepStrictEqual} from 'node:util';
import type {ComputePlan} from './compute.js';
import {guardianPaths} from './workspace.js';

// These are installation grants, never task classifiers. Dependencies are
// explicit in both the frozen set and each command handed to the guardian.
const packs=['linux','development','web','re','pwn','crypto','misc','forensics','scientific'] as const;
export type ResearchPack=typeof packs[number];
const discovery:Record<ResearchPack,string>={
  linux:'restricted shell, pipes, redirection, sort, head, cat, grep, sed, awk, find',
  development:'C (cc, tcc), JavaScript (duk), Python modules',
  web:'links -dump, Python HTTP server, private loopback for this command only',
  re:'elfinfo and sourceinfo for ELF sections and Python AST; python3 -m pdb for your own source',
  pwn:'cc-run for your own C samples; py_compile and pdb for your own Python source',
  crypto:'SymPy for algebra, elementary arithmetic and matrices',
  misc:'Pillow, PyAV (reformat threads=1, stream.cctx.thread_count=1), pypdf and openpyxl for pictures, audio, video and documents',
  forensics:'mformat, mdir, mcopy, mtype, text logs and SQLite',
  scientific:'NumPy, petl and pygal for arrays, tables and SVG charts',
};
export function researchNames(raw:unknown):ResearchPack[] {
  if(!Array.isArray(raw) || Object.getPrototypeOf(raw)!==Array.prototype || raw.length>packs.length ||
      Reflect.ownKeys(raw).length!==raw.length+1)throw new Error('Invalid research packs');
  const chosen=new Set<ResearchPack>();
  for(let i=0;i<raw.length;i++){
    const key=Object.getOwnPropertyDescriptor(raw,i)?.value;
    if(!packs.includes(key) || chosen.has(key))throw new Error('Invalid research pack');
    chosen.add(key);
  }
  if(chosen.size)chosen.add('linux');
  if(chosen.has('pwn'))chosen.add('development');
  return [...chosen].sort();
}

const root=fileURLToPath(new URL('../../../',import.meta.url));
const readLock=(file:string)=>{
  const path=join(root,'scripts',file);
  const s=lstatSync(path);
  if(!s.isFile() || s.nlink!==1 || s.mode&0o022 || s.size>1<<20 ||
      (s.uid!==0 && s.uid!==process.getuid?.()) || realpathSync(path)!==path)
    throw new Error('Untrusted research manifest');
  const bytes=readFileSync(path);
  return {hash:createHash('sha256').update(bytes).digest('hex'),lock:JSON.parse(bytes.toString('utf8')) as
    {id:string;versions:Record<string,string>;hashes:Record<string,string>}};
};
const compute:ComputePlan=Object.freeze({cpuSeconds:8,maxCpuSeconds:8,memoryBytes:256<<20,maxMemoryBytes:256<<20,totalCpuSeconds:900});
export function researchPolicy(enabled:readonly ResearchPack[]) {
  const initial=researchNames(enabled);
  if(process.platform!=='linux' || process.arch!=='x64' || !initial.length)
    throw new Error('Research packs require Linux x86-64');
  const {hash:manifest,lock}=readLock('research-packs.linux-x86_64.lock.json');
  const {hash:pythonManifest,lock:python}=readLock('python-kits.linux-x86_64.lock.json');
  if(!/^[a-zA-Z0-9][.a-zA-Z0-9_-]{0,120}$/.test(lock.id) || python.versions.runtime!=='3.13.5' ||
      !initial.every(k=>typeof lock.versions[k]==='string' && /^[\w.+-]{1,80}$/.test(lock.versions[k]!) &&
      /^[a-f0-9]{64}$/.test(lock.hashes[k]!) && !/^0+$/.test(lock.hashes[k]!)))throw new Error('Invalid research manifest');
  const tools=Object.fromEntries(initial.map(k=>[k,discovery[k]]));
  const versions=Object.fromEntries(initial.map(k=>[k,lock.versions[k]!]));
  const pythonVersions={runtime:python.versions.runtime,...(initial.includes('misc') && {Pillow:python.versions.misc}),
    ...(initial.includes('scientific') && {NumPy:python.versions.scientific})};
  return {id:lock.id,initial,manifest,pythonManifest,versions,pythonVersions,tools,compute,
    backend:'bubblewrap',command:'shell',wallSeconds:12,maxProcesses:4,maxStages:64,temporaryBytes:8<<20,
    stageCpu:'whole-seconds',pipeline:'equal-shares',background:'half-remaining',selection:'per-command',network:false,
    privateLoopback:initial.includes('web'),persistentServices:false} as const;
}
export type ResearchPolicy=ReturnType<typeof researchPolicy>;
export type ResearchMount={packs:ResearchPack[];manifest:string;pythonManifest:string};

export function assertResearch(policy:ResearchPolicy) {
  if(!isDeepStrictEqual(policy,researchPolicy(policy.initial)))throw new Error('Research environment changed');
}
export function selectResearch(policy:ResearchPolicy|undefined,args:Record<string,unknown>):ResearchMount|undefined {
  if(args.command!=='shell'){
    if(Object.hasOwn(args,'packs'))throw new Error('Packs require a shell command');
    return;
  }
  if(!policy || Object.hasOwn(args,'libraries'))throw new Error('Missing shell grant');
  const selected=Object.hasOwn(args,'packs')?researchNames(args.packs):policy.initial;
  const use:ResearchPack[]=selected.length?selected:['linux'];
  if(use.some(k=>!policy.initial.includes(k)))throw new Error('Unavailable research pack');
  return {packs:use,manifest:policy.manifest,pythonManifest:policy.pythonManifest};
}

export function verifyResearch(policy:ResearchPolicy) {
  assertResearch(policy);
  const result=execFileSync('/usr/bin/python3',['-IBS','probe.py','research',policy.initial.join(',')],{
    cwd:join(root,'scripts/isolation'),env:{PATH:'/usr/bin:/bin',HOME:'/nonexistent',...guardianPaths()},
    encoding:'utf8',timeout:120000,stdio:['ignore','pipe','pipe']});
  const proof=JSON.parse(result);
  if(!isDeepStrictEqual(proof.packs,policy.initial) || proof.manifest!==policy.manifest ||
      proof.pythonManifest!==policy.pythonManifest ||
      ['shell','pipeline','limits','isolated','cleanup','loopback'].some(k=>proof.checks?.[k]!==true) ||
      !Object.values(proof.checks).every(x=>x===true))throw new Error('Unverified research environment');
  assertResearch(policy);
}
