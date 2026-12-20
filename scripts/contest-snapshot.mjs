// Read-only source manifest for the pinned Contest-CTF release. No HTTP or Git subprocesses.
import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { join, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

const original='2f231e74c0aa83c1b37713b2daacb7726e06f03bacda702d56ea3e6387c73b1e';
const operations='4bbb1de71d14acc17d8a4278e2efdc6d6d893f4f4b254aa4d661d2c28aac0d95';
const supplementary='104671dcffc7596978e2c239014d8fa2050adaff807dfb73f6721686a628fb9f';
const crate='a4fb8c756f37f6ddc4fba75eea8c3aac3c8046689fa55250de568985ab0b3d9a';
const crateEvent={event:'CrateCTF',format:'cratectf',repo:'CrateOrg/crate-ctf',commit:'5a73287ce3a64af87c5bbe073a3f6d5c80c45eab'};
const events={
  cr22:{...crateEvent,year:2022},
  cr23:{...crateEvent,year:2023},
  ui21: {"event":"UIUCTF","year":2021,"format":"uiuctf","repo":"sigpwny/UIUCTF-2021-Public","commit":"e792cf4a5dc4c6a4dbc5258d7a38cfd53bf22fde"},
  tj22: {"event":"TJCTF","year":2022,"format":"tjctf","repo":"TJCSec/tjctf-2022-challenges","commit":"1d1cb3001bb6180c362541d9f36392febfddc4c4"},
  bc6: {"event":"BCACTF","year":2025,"format":"bcactf","repo":"BCACTF/bcactf-6.0","commit":"6033c02c623bab4f5231d1bf11905bd98f5a5b53"},
  im25: {"event":"ImaginaryCTF","year":2025,"format":"ictf","repo":"ImaginaryCTF/ImaginaryCTF-2025-Challenges","commit":"38ac5e6f7017683f906bcb1d8eb811096ee95b95"},
  tj23: {"event":"TJCTF","year":2023,"format":"tjctf","repo":"TJCSec/tjctf-2023-challenges","commit":"44a0fdb7a14be03bf90bd35a42b05660ef64a781"},
  tj24: {"event":"TJCTF","year":2024,"format":"tjctf","repo":"TJCSec/tjctf-2024-challenges","commit":"0728d75eaf12102fc90fec56d6c8baaa8bf44b9d"},
  tj25: {"event":"TJCTF","year":2025,"format":"tjctf","repo":"TJCSec/tjctf-2025-challenges","commit":"1dac2f95c76973c01d6931753334cbc63e2aeaef"}
};
// ID, official metadata path and blob, original attachment path and blob, size.
const releases=new Map([
  [crate,[
    ["cr22-corduroy","2022/misc/Corduroy/challenge.yml","d05316edbee9d9997a78558cfd1ffd7681b422e8","2022/misc/Corduroy/ljud.wav","02e45cb0f796d8fa03813b27fa432672597e8f52",540486],
    ["cr23-testbild","2023/forensics/Testbild/challenge.yml","17a5ab804f9c2336f1fd17a24a40519ad8c436e5","2023/forensics/Testbild/challenge.png","a2c555fdd20b9b1c3bb1d88c315f43932d5990ab",16260]
  ]],
  [operations,[
    ["ui21-qrious-transmissions","misc/qrious_transmissions/challenge.yml","3ecd923d43113b9efac564fb0f857b55706cb3e5","misc/qrious_transmissions/info.txt","9be4e3891b22d0041a23e6ba1bcc33c9191aac2c",41036]
  ]],
  [supplementary,[
    ["tj22-cool-school","forensics/cool-school/challenge.yml","d66ceca99cc535474eb6e5ece9f551cb7570c55a","forensics/cool-school/image.png","6afacaa5c35636ffc740987181959545504aa1a8",672954],
    ["tj22-spongebob","forensics/spongebob/challenge.yml","7efbec6b2d928728c7ccc7d801e5e973660aa42f","forensics/spongebob/image.png","52fe5242dc89d56934c3b16e8c329e1b9da0879c",265797]
  ]],
  [original,[
  ["bc6-bad-grades","bad-grades/chall.yaml","171a0b60487d45ba057421a4680483a5821e5734","bad-grades/transcript.txt","3d19addb29282fdad8cabf4a2b4e1f3da14a8ef3",1497],
  ["bc6-goodcomms","goodcomms/chall.yaml","64bfae20ef54c7eeb6b6fdf936956688cceeae80","goodcomms/comms.wav","a5f854ec233459a532251622a3124769f676f319",2409682],
  ["im25-dinosaur","Forensics/dinosaur/metadata.yaml","efe16ab9fd25a6afca3a55a1c83797dcb346b847","Forensics/dinosaur/dist/STEGosaurus.txt","5148cc76b26d8068a581be68525e8391e678f50f",480139],
  ["tj23-beep-boop-robot","forensics/beep-boop-robot/challenge.yaml","a6957396af033bd07075352d47447cbd0d56ad67","forensics/beep-boop-robot/robot.wav","19833f800c3f93122f29bfc33fce114ff7623b74",281936],
  ["tj24-minisculest","forensics/minisculest/challenge.yaml","18ba9ea2267f941bbbf6dd8c7dca23204bbb5ee4","forensics/minisculest/minisculest.png","9ff544a7da4a750980b9155ddc49e9abff972aa3",20824],
  ["tj24-pals","forensics/pals/challenge.yaml","d09e8a0925027c257829fe8ff21957003cd75bea","forensics/pals/pals.png","875c26478068a5faa46e8efa269faffd8dabfa19",7197],
  ["tj24-puzzling","misc/puzzling/challenge.yaml","947f95c9f2071e638beefa5a70c1979cfad44d2b","misc/puzzling/shuffled.png","853358e21f6bbc9f1150b4df0174718e01958686",236607],
  ["tj25-hidden-message","forensics/hidden-message/challenge.yaml","48f9a4d55f3d1a8ffc559a0388a87ed68c1124de","forensics/hidden-message/suspicious.png","c27c620ff2dd158cec868e81bb89a3532d1d6268",809],
  ["tj25-masked","misc/masked/challenge.yaml","e756e448c5d1a94ef74d5ada9af1ba8fedf2b1a7","misc/masked/qrcode.png","7c382325c32e1da202035709dad5a6e6814b214f",726],
  ["tj25-mouse-trail","misc/mouse-trail/challenge.yaml","80010a4e91b9a584ecb2ed346e7496fbda6678c0","misc/mouse-trail/mouse_movements.txt","958bbe04e19e59a0fd37f74edd4a0c51eca80fcb",35142]
]]
]);

const sha256=b=>createHash('sha256').update(b).digest('hex');
const blob=b=>createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex');
const ensure=condition=>{if(!condition)throw new Error('Snapshot mismatch');};
const origin=id=>events[id.split('-')[0]];
const local=(id,path)=>id+posix.extname(path);

function source(dir,file,limit,git) {
  const path=join(dir,file);
  ensure(realpathSync(path)===path);
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    const st=fstatSync(fd);
    ensure(st.isFile()&&st.size>0&&st.size<=limit&&st.nlink===1&&st.uid===process.getuid()&&!(st.mode&0o077));
    const b=readFileSync(fd);
    ensure(b.length===st.size&&blob(b)===git);
    return b;
  } finally {closeSync(fd);}
}

function build(dir,files,revision) {
  const rows=[],assets=new Map();
  for(const [id,metadata,metadataGit,path,assetGit,bytes] of files){
    const {repo,commit,event,year,format}=origin(id);
    const yaml=source(dir,local(id,metadata),1<<20,metadataGit);
    const raw=source(dir,local(id,path),bytes,assetGit);
    const record=parse(new TextDecoder('utf-8',{fatal:true}).decode(yaml),{maxAliasCount:0,logLevel:'silent'});
    const {name:title,description}=record;
    const flag=record.flag??(record.flags?.length===1?record.flags[0]:undefined);
    const declared=record.provide??record.distribution??record.files?.map(f=>typeof f==='string'?f:f.src);
    ensure(declared?.length===1&&path===posix.dirname(metadata)+'/'+(record.distribution?'dist/':'')+declared[0].replace(/^\.\//,''));
    ensure(raw.length===bytes&&typeof flag==='string'&&flag.startsWith(format+'{')&&flag.endsWith('}'));
    ensure(!raw.includes(flag)&&![title,description,posix.basename(path)].some(s=>s.includes(flag)));
    const originalCategory=record.categories?.[0]?.replace(/^foren$/,'forensics')??record.category?.toLowerCase()??path.split('/')[0];
    const category=revision===crate ? new Map([['övriga','misc'],['forensik','forensics']]).get(originalCategory) : originalCategory;
    ensure(category);
    rows.push({id,event,year,category,points:record.type==='dynamic'?null:record.value??null,title,description,format,repo,commit,
      metadata,metadataGit,path,assetGit,bytes,sha256:sha256(raw),expected:sha256(flag)});
    assets.set(id+'.asset',raw);
  }
  const catalog=JSON.stringify(rows);
  ensure(sha256(catalog)===revision);
  assets.set('catalog.json',catalog);
  return assets;
}

function directory(path) {
  const st=lstatSync(path);
  ensure(st.isDirectory()&&realpathSync(path)===path&&st.uid===process.getuid()&&!(st.mode&0o022));
}

function run(args){
  const pinned=args[0]==='--revision';
  const revision=pinned?args[1]:original;
  const files=releases.get(revision);
  const [mode,input,...extra]=args.slice(pinned?2:0);
  ensure(files && !extra.length);
  if(mode==='list'&&input===undefined){
    for(const [id,metadata,,path] of files){
      const {repo,commit}=origin(id);
      for(const p of [metadata,path])
        console.log(local(id,p)+'\thttps://raw.githubusercontent.com/'+repo+'/'+commit+'/'+p);
    }
    return;
  }
  if(!['verify','prepare'].includes(mode)||!input||extra.length)
    throw new Error('Invalid arguments');
  const dir=resolve(input);
  directory(dir);
  const assets=build(dir,files,revision);
  if(mode==='prepare'){
    const parent=fileURLToPath(new URL('../benchmarks',import.meta.url));
    directory(parent);
    const root=join(parent,'contest-static-'+revision.slice(0,10));
    // No overwrite. Publish the protected catalog only after all attachments.
    mkdirSync(root,{mode:0o700});
    for(const [name,data] of assets)writeFileSync(join(root,name),data,{mode:0o400,flag:'wx'});
  }
  console.log(mode,files.length,revision);
}
try {
  process.umask(0o077);
  run(process.argv.slice(2));
} catch {
  // YAML errors can include private source excerpts. Never print them.
  console.error('Failed to verify or prepare the pinned source. Use [--revision SHA256] list, verify DIR or prepare DIR. Check original files, permissions and destination.');
  process.exitCode=1;
}
