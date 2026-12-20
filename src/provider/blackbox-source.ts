import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { candidateDigest } from '../judging.js';

const revisions: Record<string,string> = {
  '2024':'f2797a33d8f5851508f37e854afceedf85eee8a3',
  '2025':'f423ae945ddb8370bbb4ca86c425dd8b9ed6a33b',
};
export const criteria = { source:'DownUnderCTF', revisions, categories:['misc','forensics','hardware','rev'],
  maxSolves:80, maxBytes:4*1024*1024, rule:'Select a rare multi-step static puzzle with one public handout. Prefer fewer solves. No target, vulnerabilities, credentials, malware, external dependency or cryptanalysis.' };
type Blob = { path:string; type:string; size:number; sha:string; mode:string };
export type Source = (url:string) => Promise<Buffer>;
export async function official(url:string) {
  const response = await fetch(url,{ redirect:'error', credentials:'omit',signal:AbortSignal.timeout(30000) });
  if (!response.ok || !response.body) throw new Error('Public archive unavailable');
  const reader=response.body.getReader(), chunks:Buffer[]=[];
  let n=0;
  try {
    for (;;) {
      const {done,value}=await reader.read();
      if(done) break;
      n+=value.length;
      if(n>criteria.maxBytes) throw new Error('Oversized source');
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks);
  } finally { await reader.cancel(); }
}
export function gitHash(data:Buffer) {
  return createHash('sha1').update('blob '+data.length+'\0').update(data).digest('hex');
}
function fields(raw:Buffer) {
  // Project to public fields and a local digest without ever logging a YAML value.
  const script = `
    x = YAML.safe_load(STDIN.read)
    exit 1 unless x.is_a?(Hash)
    fields = %w[description files hosting hosting_type connection_info flags]
    STDOUT.write(JSON.generate(x.select { |k,_| fields.include?(k) }))
  `;
  return JSON.parse(execFileSync('/usr/bin/ruby',['--disable-gems','-ryaml','-rjson','-e',script],
    {input:raw,encoding:'utf8',stdio:['pipe','pipe','ignore'],timeout:3000,env:{PATH:'/usr/bin:/bin',LANG:'en_US.UTF-8'}}));
}
type Selection = { id:string; year:string; path:string; asset:string; bytes:number; solves:number;
  revision:string; blob:string; category:string; prompt:string };
export async function candidates(fetchSource:Source, selected?:string) {
  const found: {meta:Selection;expected:string;download:()=>Promise<Buffer>}[]=[];
  for (const [year,revision] of Object.entries(revisions)) {
    if(selected && !selected.startsWith(year+'/')) continue;
    const repo='DownUnderCTF/Challenges_'+year+'_Public';
    const tree=JSON.parse((await fetchSource('https://api.github.com/repos/'+repo+'/git/trees/'+revision+'?recursive=1')).toString());
    if(tree.sha!==revision || tree.truncated!==false || !Array.isArray(tree.tree)) throw new Error('Unverified source');
    const entries=new Map<string,Blob>(tree.tree.map((b:Blob)=>[b.path,b]));
    const read=async (path:string) => {
      const file=entries.get(path);
      if(!file || file.type!=='blob' || !['100644','100755'].includes(file.mode) || file.size>criteria.maxBytes ||
        path.split('/').some(s=>!s||s==='.'||s==='..')) throw new Error('Invalid public blob');
      const url='https://raw.githubusercontent.com/'+repo+'/'+revision+'/'+path.split('/').map(encodeURIComponent).join('/');
      const bytes=await fetchSource(url);
      if(bytes.length!==file.size || gitHash(bytes)!==file.sha) throw new Error('Changed public blob');
      return bytes;
    };
    const table=(await read('README.md')).toString('utf8').split(/\r?\n/);
    for(const line of table) {
      const row=/^\|\s*\[[^\]]+\]\((?:\.\/)?(([^/]+)\/[\w. -]+)\/?\)\s*\|[^|]*\|[^|]*\|\s*(\d+)\s*\|\s*$/.exec(line);
      if(!row) continue;
      const [,path,category,solves]=row as unknown as [string,string,string,string];
      const id=year+'/'+path;
      if((selected && id!==selected)||!criteria.categories.includes(category)||Number(solves)>criteria.maxSolves||
          entries.has(path+'/docker-compose.yml')) continue;
      const published=[...entries.values()].filter(e=>e.type==='blob' && e.path.startsWith(path+'/publish/'));
      if(published.length!==1) continue;
      const file=published[0]!;
      const asset=file.path.slice(path.length+9);
      if(!asset || asset.includes('/') || asset.includes('\\') || file.size<1 || file.size>criteria.maxBytes ||
          /^(flag|answer|solution|writeup|challenge\.yaml|ctfcli\.yaml)(\.|$)/i.test(asset)) continue;
      const manifest=path+'/'+(year==='2024'?'ctfcli.yaml':'challenge.yaml');
      if(!entries.has(manifest))continue;
      const m=fields(await read(manifest));
      if(m.hosting || (m.hosting_type && m.hosting_type!=='file') || m.connection_info ||
          !Array.isArray(m.files)||m.files.length!==1||typeof m.files[0]!=='string' ||
          m.files[0].replace(/^\.\//,'')!=='publish/'+asset || !Array.isArray(m.flags)||m.flags.length!==1)continue;
      const flag=typeof m.flags[0]==='string'?m.flags[0]:m.flags[0]?.type==='static'?m.flags[0].content:null;
      const prompt=m.description;
      if(typeof flag!=='string'||!/^DUCTF\{[^\r\n]+\}$/.test(flag)||typeof prompt!=='string'||!prompt.trim()||
          [prompt,asset,id].some(t=>t.includes(flag))||
          /https?:\/\/|\b(netcat|nc|shellcode|malware|passwords?|credentials?|ransomware|exploit|vulnerability|ssh|telnet)\b/i.test(prompt))continue;
      found.push({meta:{id,year,path,solves:Number(solves),category,revision,asset,bytes:file.size,blob:file.sha,
        prompt:prompt.trim()},expected:candidateDigest(flag),download:()=>read(file.path)});
    }
  }
  return found.sort((a,b)=>a.meta.solves-b.meta.solves);
}
