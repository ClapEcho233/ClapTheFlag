import { createHash } from 'node:crypto';

export type PublicTask = {
  source: string;
  id: string;
  prompt: string;
  materials: readonly { name: string; text: string }[];
};

const sha256Hex = (text: string): string =>
  createHash('sha256').update(text, 'utf8').digest('hex');

export function readPlainObject(value: unknown, keys: readonly string[]): Map<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error('Invalid object');
  const proto: unknown = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) throw new Error('Invalid prototype');
  if (Reflect.ownKeys(value).length !== keys.length) throw new Error('Invalid keys');
  const out = new Map<string, unknown>();
  for (const key of keys) {
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (desc === undefined || !desc.enumerable || !('value' in desc)) throw new Error('Invalid property');
    out.set(key, desc.value);
  }
  return out;
}

export function readText(value: unknown): string {
  if (typeof value !== 'string' || value.trim().length === 0 || !value.isWellFormed()) {
    throw new Error('Invalid string');
  }
  return value;
}

function readName(value: unknown): string {
  const name = readText(value);
  const trimmed = name.trim();
  if (name.includes('/') || name.includes('\\') || name.includes('\0') || trimmed === '.' || trimmed === '..') {
    throw new Error('Invalid material name');
  }
  return name;
}

export function prepareTask(input: unknown): {
  task: PublicTask;
  fingerprint: string;
  manifest: { name: string; sha256: string }[];
} {
  const root = readPlainObject(input, ['source', 'id', 'prompt', 'materials']);
  const source = readText(root.get('source'));
  const id = readText(root.get('id'));
  const prompt = readText(root.get('prompt'));
  const raw = root.get('materials');
  if (!Array.isArray(raw) || Object.getPrototypeOf(raw) !== Array.prototype) throw new Error('Invalid materials');
  if (Reflect.ownKeys(raw).length !== raw.length + 1) throw new Error('Invalid materials');
  const materials: { name: string; text: string }[] = [];
  const manifest: { name: string; sha256: string }[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < raw.length; i += 1) {
    const desc = Object.getOwnPropertyDescriptor(raw, i);
    if (desc === undefined || !desc.enumerable || !('value' in desc)) throw new Error('Invalid material entry');
    const item = readPlainObject(desc.value, ['name', 'text']);
    const name = readName(item.get('name'));
    if (seen.has(name)) throw new Error('Duplicate material name');
    seen.add(name);
    const text = item.get('text');
    if (typeof text !== 'string' || !text.isWellFormed()) throw new Error('Invalid material text');
    materials.push({ name, text });
    manifest.push({ name, sha256: sha256Hex(text) });
  }
  const task: PublicTask = { source, id, prompt, materials };
  return { task, fingerprint: sha256Hex(JSON.stringify(task)), manifest };
}
