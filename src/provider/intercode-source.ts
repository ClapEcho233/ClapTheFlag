import { createHash } from 'node:crypto';
import { constants, closeSync, fstatSync, openSync, readFileSync, realpathSync } from 'node:fs';
import { join,resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { candidateDigest } from '../judging.js';

// These are digests of the public dataset index and the sorted Git object
// list, never a judge, candidate, solution or individual task feature.
export const intercode = {
  dataset:'InterCode-CTF', revision:'c3e46d827cfc9d4c704ec078f7abf9f41e3191d8',
  metadata:'7d5c29724d23719de369e31126c26ebc9a925ae21769f1c3c029abf074def126',
  assets:'0412b057543d67386730d68151c90453765548d96cf16bde2424798c98b14ebf',
  maximumBytes:4*1024*1024, categories:['General Skills','Forensics','Reverse Engineering'],
  rule:'Reviewed passive text, register arithmetic, single JPEG, or prompt only. No binaries, scripts, archives, services, credentials or cryptanalysis.',
} as const;
const root=fileURLToPath(new URL('../../../benchmarks/intercode-ctf-c3e46d8/static/',import.meta.url));
const hash=(b:Buffer)=>createHash('sha256').update(b).digest('hex');
type RecordRow={task_id:number;query:string;source:string;tags:string[];gold:string};
type Asset=[path:string,bytes:number,oid:string];

function file(dir:string,name:string,max:number) {
  const path=join(dir,name);
  if(realpathSync(path)!==path)throw new Error('Indirect dataset path');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    const st=fstatSync(fd);
    if (!st.isFile() || st.nlink!==1 || st.size<1 || st.size>max || st.uid!==process.getuid?.() || st.mode & 0o077)
      throw new Error('Untrusted dataset file');
    const bytes=readFileSync(fd);
    if(bytes.length!==st.size)throw new Error('Changed dataset file');
    return bytes;
  }finally{closeSync(fd);}
}

// Only the isolated mock ledger can supply a fixture directory.
export function intercodeTask(id:string,fixture?:string) {
  if(!/^ic-(0|[1-9]\d{0,4})$/.test(id))throw new Error('Invalid InterCode ID');
  const dir=resolve(fixture??root);
  const metadata=file(dir,'ic_ctf.json',1<<20), list=file(dir,'assets.json',1<<20);
  if(!fixture && (hash(metadata)!==intercode.metadata || hash(list)!==intercode.assets))
    throw new Error('Changed InterCode source');
  const rows=(JSON.parse(metadata.toString('utf8')) as RecordRow[]).filter(r=>'ic-'+r.task_id===id);
  const row=rows[0];
  if(rows.length!==1 || !row || !Number.isSafeInteger(row.task_id) || !Array.isArray(row.tags) ||
      row.tags.length!==1 || !intercode.categories.some(c=>c===row.tags[0]) ||
      typeof row.query!=='string' || !row.query.trim() || typeof row.gold!=='string' || !/^picoCTF\{.+\}$/.test(row.gold) ||
      row.query.includes(row.gold) || !/^https:\/\/play\.picoctf\.org\/practice\/challenge\/[0-9]+$/.test(row.source) ||
      /https?:|(?:en|de)crypt|crypt\w*|cipher|password|exploit|credential|malware|vulnerab|ransom|phish|(?:^|\W)(?:nc|shell|connect|login|ssh|netcat|telnet|download|server)\b/i.test(row.query))
    throw new Error('Not a passive InterCode question');
  const prefix='data/ctf/task_assets/'+row.task_id+'/';
  const assets=(JSON.parse(list.toString('utf8')) as Asset[]).filter(([path])=>path.startsWith(prefix) && !path.startsWith(prefix+'solution/'))
    .filter(([path])=>!/^(?:README\.md|\.placeholder|solve\.py|solution\.py|[\w-]+_download_url\.txt)$/i.test(path.slice(prefix.length)));
  const entry=assets[0],asset=entry?entry[0].slice(prefix.length):null;
  if(assets.length>1 || entry && (!asset || !/^[a-zA-Z0-9_-]+(?:(?:\.[a-zA-Z0-9_-]+)*\.(?:txt|jpe?g))?$/i.test(asset) ||
       /^(?:flag(?:\.txt)?|private|solution|solve|write.?up)$/i.test(asset) || asset.includes(row.gold)) ||
      row.tags[0]==='Reverse Engineering' && (!asset?.endsWith('.txt') || !/\bregister\b/i.test(row.query)))
    throw new Error('Unsupported InterCode attachment');
  let raw:Buffer|undefined;
  if(entry && asset){
    raw=file(dir,row.task_id+'.asset',intercode.maximumBytes);
    if(raw.length!==entry[1] || createHash('sha1').update('blob '+raw.length+'\0').update(raw).digest('hex')!==entry[2])
      throw new Error('InterCode attachment mismatch');
    if(/\.jpe?g$/i.test(asset)){
      if(raw.readUIntBE(0,3)!==0xffd8ff || !raw.includes(Buffer.from([255,217])) ||
         ['504b0304','7f454c46','d0cf11e0a1b11ae1'].some(s=>raw!.includes(Buffer.from(s,'hex'))))
        throw new Error('Unsafe JPEG');
    }else{
      const text=new TextDecoder('utf8',{fatal:true}).decode(raw);
      if(/[^\P{Cc}\n\r\t]/u.test(text) || text.trim()===row.gold)throw new Error('Not a plain text attachment');
    }
  }
  const origin=row.source.split('/').at(-1)!;
  return {meta:{id,split:'public',event:'picoCTF',year:null,points:null,category:row.tags[0]!,asset,origin,
    bytes:raw?.length??0,sha256:raw?hash(raw):null,prompt:row.query+'\nSubmit the complete flag in picoCTF{...} format.'},
    raw,expected:candidateDigest(row.gold)};
}
