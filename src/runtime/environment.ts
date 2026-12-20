import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {digest} from './policy.js';
import {commandNames} from './work-policy.js';
import {guardianPaths} from './workspace.js';

// Only explicitly metered work plans collect this identity. Use the same
// interpreter and platform choice as the existing guardian. No host paths,
// package inventories, ambient environment or user input enter a tool reply.
const snapshot=String.raw`
import sys,json
sys.path.insert(0,'.')
import guardian as g
from pathlib import Path
p=g.proof()
app=Path(sys.prefix).resolve()/'Resources/Python.app/Contents/MacOS/Python'
python=(app if app.is_file() else Path(sys.executable).resolve()) if g.DARWIN else Path('/usr/bin/python3')
commands={name:g.digest((python if name=='python3' else Path('/usr/bin')/name).read_bytes()) for name in g.COMMANDS}
del p['backend']
print(json.dumps(dict(proof=p,commands=commands)))`;

export function environment() {
  const data=JSON.parse(execFileSync('/usr/bin/python3',['-IBS','-c',snapshot],{
    cwd:fileURLToPath(new URL('../../../scripts/isolation/',import.meta.url)),
    encoding:'utf8',timeout:5000,env:{PATH:'/usr/bin:/bin',...guardianPaths()},
  })) as {proof:{platform:string;kernel:string;runtime:string;policy:string;backendDigest:string};commands:Record<string,string>};
  if (digest(Object.keys(data.commands))!==digest(commandNames) ||
      ![data.proof.backendDigest,data.proof.policy,...Object.values(data.commands)].every(s=>/^[0-9a-f]{64}$/.test(s)))
    throw new Error('Missing execution dependencies');
  const view={environment:'lightweight',platform:data.proof.platform,python:data.proof.runtime,
    libraries:'isolated Python standard library, subject to sandbox',commands:commandNames,
    switching:false,packages:false,subprocesses:false,network:false,fingerprint:digest(data)};
  return {view,executables:data.commands};
}
