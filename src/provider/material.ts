import { createHash } from 'node:crypto';
import {
  closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, readSync, realpathSync, type BigIntStats,
} from 'node:fs';
import { isAbsolute, join, resolve, win32 } from 'node:path';
import { readPlainObject, readText, type PublicTask } from '../material.js';
import { digest } from '../runtime/policy.js';

const MAX_INLINE_BYTES = 65_536;
const MAX_ATTACHMENT_BYTES = 4 * 1024 * 1024;
const FIELDS = ['source', 'id', 'prompt', 'origin', 'index', 'category'];

function fileVersion(stat: BigIntStats) {
  if (!stat.isFile() || stat.nlink !== 1n) throw new Error('Unsafe material file');
  return [stat.dev, stat.ino, stat.size, stat.ctimeNs, stat.mtimeNs].join('/');
}

function directoryVersion(path: string) {
  const stat = lstatSync(path, { bigint: true });
  if (!stat.isDirectory()) throw new Error('Unsafe material directory');
  return [stat.dev, stat.ino, stat.ctimeNs].join('/');
}

function readFile(path: string, checkDirectory: () => void, attachment: boolean) {
  const version = fileVersion(lstatSync(path, { bigint: true }));
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd, { bigint: true });
    checkDirectory();
    if (fileVersion(stat) !== version) throw new Error('Material file changed');
    if (attachment && stat.size > BigInt(MAX_ATTACHMENT_BYTES)) throw new Error('Attachment exceeds 4 MiB');
    if (!attachment && stat.size > 65536n) throw new Error('Manifest exceeds 64 KiB');
    const bytes = Buffer.alloc(Number(stat.size));
    for (let pos = 0; pos < bytes.length;) {
      const n = readSync(fd, bytes, pos, bytes.length - pos, pos);
      if (!n) throw new Error('Material file changed');
      pos += n;
    }
    if (version !== fileVersion(fstatSync(fd, { bigint: true })) ||
        version !== fileVersion(lstatSync(path, { bigint: true }))) throw new Error('Material file changed');
    checkDirectory();
    return bytes;
  } finally { closeSync(fd); }
}

export function originalMaterial(directory: string, root = resolve('benchmarks')): {
  task: PublicTask; hash: string | null; directory: string; bytes: number; raw?: Buffer;
  provenance:{manifest:string;origin:string;family:string|null};
} {
  readText(directory);
  if (isAbsolute(directory) || win32.parse(directory).root || /[\\\0]/.test(directory)) {
    throw new Error('Invalid relative material path');
  }
  const parts = directory.split('/').filter(p => p && p !== '.');
  if (parts.some(p => p === '..' || p.toLowerCase() === 'private')) throw new Error('Invalid material path');
  let path = resolve(root);
  let version = directoryVersion(path);
  path = realpathSync(path);
  for (const part of parts) {
    path = join(path, part);
    version = directoryVersion(path);
  }
  const checkDirectory = () => {
    if (realpathSync(path) !== path || directoryVersion(path) !== version) throw new Error('Unsafe material path');
  };
  checkDirectory();
  // Only the task folder is listed. The independent judge's private
  // directory is never entered or interpreted as a source of attachments.
  const files = readdirSync(path, { withFileTypes: true });
  if (files.some(f => f.name === 'private' ? !f.isDirectory() : !f.isFile())) throw new Error('Unsafe material entry');
  const names = files.filter(f => f.name !== 'private').map(f => f.name);
  if (names.length > 2 || !names.includes('task.json')) throw new Error('Missing or unexpected attachment');
  const manifest = readFile(join(path, 'task.json'), checkDirectory, false);
  let fields: Map<string, unknown>;
  try {
    const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(manifest));
    fields = readPlainObject(parsed, [...FIELDS,...(Object.hasOwn(parsed,'family')?['family']:[]),
      ...(Object.hasOwn(parsed,'asset')?['asset','sha256']:[])]);
    for (const name of FIELDS) readText(fields.get(name));
  } catch { throw new Error('Invalid task manifest'); }
  const task: PublicTask = {
    source: readText(fields.get('source')), id: readText(fields.get('id')), prompt: readText(fields.get('prompt')),
    materials: [],
  };
  // A dataset revision or a directory label is not itself a family.
  // Keep provenance local and bind an explicit family across mirrors.
  const provenance={manifest:createHash('sha256').update(manifest).digest('hex'),
    origin:digest([fields.get('origin'),fields.get('index'),fields.get('category')]),
    family:fields.has('family')?digest(['declared',readText(fields.get('family')).normalize('NFC')]):null};
  if (!fields.has('asset') || (fields.get('asset') === null && fields.get('sha256') === null)) {
    if (names.length !== 1) throw new Error('Unexpected attachment');
    return { task, hash: null, directory: path, bytes: 0,provenance };
  }
  if (names.length !== 2) throw new Error('Missing attachment');
  const asset = readText(fields.get('asset'));
  if (/[\\/\0]/.test(asset) || win32.parse(asset).root || ['.', '..', 'task.json', 'private'].includes(asset.toLowerCase()) ||
      !names.includes(asset)) {
    throw new Error('Invalid or unexpected attachment');
  }
  const expected = readText(fields.get('sha256')).toLowerCase();
  const raw = readFile(join(path, asset), checkDirectory, true);
  const hash = createHash('sha256').update(raw).digest('hex');
  if (hash !== expected) throw new Error('Attachment SHA-256 mismatch');
  let text: string | undefined;
  if (raw.length <= MAX_INLINE_BYTES) {
    // Keep the BOM, original line endings and every other UTF-8 byte.
    try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw); }
    catch (error) {
      if (!(error instanceof TypeError)) throw error;
    }
  }
  const bytes = raw.length;
  task.materials = [{ name: asset, text: text ?? JSON.stringify({ bytes, sha256: hash }) }];
  return { task, hash, directory: path, bytes,provenance, ...(text === undefined && { raw }) };
}

export function loadMaterial(directory:string,root?:string) {
  const {provenance,...material}=originalMaterial(directory,root);
  return material;
}
