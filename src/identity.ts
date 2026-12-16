import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join, relative, resolve } from 'node:path';
import { SATURN_PLUGIN_SDK_VERSION } from '@saturn-universe/plugin-sdk';
import type { HostStatusSnapshot } from '@saturn-universe/protocol';

export async function bundleDigest(root: string) {
  root = resolve(root);
  const entries = await readdir(root, { recursive: true, withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    if (entry.isDirectory()) continue;
    if (!entry.isFile()) throw new Error('Unsupported Mode bundle entry');
    files.push(join(entry.parentPath, entry.name));
  }
  if (files.length === 0) throw new Error('Empty Mode bundle');
  const hash = createHash('sha256');
  for (const file of files.sort()) {
    const digest = createHash('sha256').update(await readFile(file)).digest('hex');
    hash.update(JSON.stringify([relative(root, file).replaceAll('\\', '/'), digest]));
  }
  return hash.digest('hex');
}

export function identify(status: HostStatusSnapshot, digest: string) {
  if (status.hostVersion !== SATURN_PLUGIN_SDK_VERSION) throw new Error('Host / SDK version mismatch');
  if (status.activeMode.ref !== 'claptheflag@1') throw new Error('Wrong active Mode');
  const plugins: unknown[] = Array.isArray(status.plugins) ? status.plugins : [];
  const [plugin, duplicate] = plugins.filter((p): p is Record<string, unknown> =>
    typeof p === 'object' && p !== null && 'id' in p && p.id === 'claptheflag');
  if (duplicate || plugin?.kind !== 'saturn-registrar' || plugin.status !== 'active' ||
      typeof plugin.version !== 'string' || !plugin.version) {
    throw new Error('ClapTheFlag plugin missing or inactive');
  }
  if (status.workspaceTools !== false) throw new Error('Unexpected workspace access');
  return Object.freeze({
    host: status.hostVersion, sdk: SATURN_PLUGIN_SDK_VERSION, mode: status.activeMode.ref,
    plugin: plugin.version, digest,
  });
}

export type Identity = ReturnType<typeof identify>;

export function requireSameVersion(frozen: Identity, current: Identity) {
  for (const key of Object.keys(current) as (keyof Identity)[]) {
    if (frozen[key] !== current[key]) throw new Error('Cannot resume with changed ' + key);
  }
}
