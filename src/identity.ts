import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readdir, readFile } from 'node:fs/promises';
import { join, relative, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { digest } from './runtime/policy.js';

// The same fields can be read from stage-3 reports. Their values are never
// imported as a Pi binding or used to grant access.
export type Identity = { host: string; sdk: string; mode: string; plugin: string; digest: string };
export const PI_VERSION = '1.10.0';
const root = fileURLToPath(new URL('../../', import.meta.url));
const packages = ['@earendil-works/pi-agent-core', '@earendil-works/pi-ai', '@earendil-works/pi-schema', '@earendil-works/pi-coding-agent'];

export async function bundleDigest(directory: string, source = false) {
  directory = resolve(directory);
  const entries = await readdir(directory, { recursive: true, withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    if (entry.isDirectory()) continue;
    if (!entry.isFile()) throw new Error('Unsupported bundle entry');
    const file = join(entry.parentPath, entry.name);
    if (!source || file.endsWith('.ts')) files.push(relative(directory, file));
  }
  if (!files.length) throw new Error('Empty bundle');
  const hash = createHash('sha256');
  for (const file of files.sort()) {
    const path = source ? join(root, 'dist/src', file.slice(0, -3) + '.js') : join(directory, file);
    if(source)hash.update(JSON.stringify([file,createHash('sha256').update(await readFile(join(directory,file))).digest('hex')]));
    hash.update(JSON.stringify([file, createHash('sha256').update(await readFile(path)).digest('hex')]));
  }
  return hash.digest('hex');
}

// No source content or local filenames are included in a frozen report.
// A checkout with no Git metadata can still be identified by its bytes.
function checkout() {
  const git=(args:string[])=>execFileSync('git',args,{cwd:root,encoding:'utf8',timeout:3000,
    env:{PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_OPTIONAL_LOCKS:'0'},
    stdio:['ignore','pipe','ignore']});
  try {
    const commit=git(['rev-parse','--verify','HEAD']).trim();
    const rows=git(['status','--porcelain=v1','--no-renames','-z','--untracked-files=all','--',
      'src','scripts/isolation','package.json','package-lock.json','tsconfig.json']).split('\0').filter(Boolean);
    const untracked=rows.filter(s=>s.startsWith('??')).length;
    return {commit,changes:{tracked:rows.length-untracked,untracked,pathsHash:digest(rows)}};
  } catch {return {commit:'unknown',changes:null};}
}

export async function buildIdentity(tools: readonly string[],includeCheckout=true) {
  const lock = JSON.parse(await readFile(join(root, 'package-lock.json'), 'utf8'));
  const components = await Promise.all(packages.map(async name => {
    const entry = fileURLToPath(import.meta.resolve(name));
    const dist = dirname(entry);
    const pkg = JSON.parse(await readFile(join(dist, '../package.json'), 'utf8'));
    const pinned = lock.packages['node_modules/' + name];
    const path = './' + relative(dirname(dist), entry);
    if (!pinned?.integrity || pkg.name !== name || pkg.version !== PI_VERSION || pinned.version !== PI_VERSION ||
        pkg.type !== 'module' || path !== './dist/index.js' || pkg.main !== path || pkg.exports?.['.']?.import !== path) {
      throw new Error('Pi dependency drift');
    }
    return [name, pkg.version, pinned.integrity, digest(pkg), path, await bundleDigest(dist)];
  }));
  const project = await bundleDigest(join(root, 'src'), true);
  const policy = await bundleDigest(join(root, 'scripts/isolation'));
  const build=await Promise.all(['package.json','tsconfig.json'].map(async p=>digest(await readFile(join(root,p),'utf8'))));
  const code=digest({components,project,policy,build,node:process.version,lock:digest(lock)});
  const identity={
    host: 'pi-agent-core@' + PI_VERSION, sdk: 'pi-ai@' + PI_VERSION, mode: 'pi/offline',
    plugin: 'faux/note@1', digest: digest([code,tools]),
  } satisfies Identity;
  return {identity,revision:{code,project,policy,...(includeCheckout?checkout():{commit:'unknown',changes:null})}};
}
export type BuildRevision=Awaited<ReturnType<typeof buildIdentity>>['revision'];

export async function identify(tools: readonly string[]) {
  return (await buildIdentity(tools,false)).identity;
}

export function requireSameVersion(frozen: Identity, current: Identity) {
  for (const key of ['host', 'sdk', 'mode', 'plugin', 'digest'] as const) {
    if (!frozen[key] || frozen[key] !== current[key]) throw new Error('Cannot resume with changed ' + key);
  }
}
