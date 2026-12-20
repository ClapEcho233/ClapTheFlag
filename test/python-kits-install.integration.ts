import assert from 'node:assert/strict';
import {execFileSync,spawnSync} from 'node:child_process';
import {copyFileSync,mkdirSync,mkdtempSync,readFileSync,readdirSync,rmSync,truncateSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {basename,join} from 'node:path';
import {test} from 'node:test';
import {assertKits,kitPolicy,verifyKits} from '../src/runtime/python-kits.js';
import {guardianPaths} from '../src/runtime/workspace.js';

if(process.env.CTF_TEST_PYTHON_KITS==='1' && process.platform==='linux' && process.arch==='x64'){
  const setup='scripts/prepare-python-kits.py';
  const manifest='scripts/python-kits.linux-x86_64.lock.json';
  const env={PATH:'/usr/bin:/bin',HOME:'/nonexistent',...guardianPaths()};
  test('T06 T25 Linux Python installation matches all four isolated kit selections',()=>{
    const policy=kitPolicy(['scientific','misc'],256);
    const {id,versions,hashes}=policy;
    assert.deepEqual(JSON.parse(execFileSync('/usr/bin/python3',['-IBS',setup,'--verify'],{env,encoding:'utf8'})),
      {id,versions,hashes});
    assert.equal(policy.backend,'bubblewrap');
    assert.deepEqual(policy.initial,['misc','scientific']);
    assert.throws(()=>assertKits({...policy,backend:'Seatbelt'}),/environment changed/);
    assert.throws(()=>assertKits({...policy,hashes:{...hashes,runtime:'a'.repeat(64)}}),/environment changed/);
    verifyKits(kitPolicy(policy.initial,128));
    verifyKits(policy);
  });

  test('T25 a same-size invalid wheel fails offline before publication',t=>{
    const root=mkdtempSync(join(tmpdir(),'kit-preparation-'));
    t.after(()=>rmSync(root,{recursive:true,force:true}));
    mkdirSync(join(root,'scripts'));
    for(const file of [setup,manifest])copyFileSync(file,join(root,file));
    const {url,size}=JSON.parse(readFileSync(manifest,'utf8')).wheels.misc;
    const wheel=join(root,basename(url));
    writeFileSync(wheel,'synthetic');
    truncateSync(wheel,size);
    const result=spawnSync('/usr/bin/python3',['-IBS',setup,'--wheel-dir',root],{cwd:root,env,encoding:'utf8'});
    assert.equal(result.status,1);
    assert.match(result.stderr,/Wheel digest mismatch/);
    assert.deepEqual(readdirSync(join(root,'data','python-kits')),[]);
  });
}
