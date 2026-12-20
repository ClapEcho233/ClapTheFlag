import { digest } from './policy.js';
import { readPlainObject, readText } from '../material.js';

type Source = { id: string; version: string; source: string; text: string };
export type ReferenceSnapshot = { revision: string; sources: Source[]; hash: string };
export class References {
  readonly #snapshot: ReferenceSnapshot;
  constructor(input: ReferenceSnapshot, approvedHash: string) {
    const root = readPlainObject(input, ['revision', 'hash', 'sources']);
    const revision = readText(root.get('revision'));
    const sources = root.get('sources');
    if (approvedHash !== root.get('hash') || !Array.isArray(sources) || !sources.length ||
        Object.getPrototypeOf(sources) !== Array.prototype || Reflect.ownKeys(sources).length !== sources.length + 1) {
      throw new Error('Reference snapshot drift');
    }
    const identities = new Set<string>();
    for (let i = 0; i < sources.length; i++) {
      const item = Object.getOwnPropertyDescriptor(sources, i);
      if (!item?.enumerable || !('value' in item)) throw new Error('Invalid reference');
      const fields = readPlainObject(item.value, ['id', 'version', 'source', 'text']);
      for (const value of fields.values()) readText(value);
      const key = digest([fields.get('id'), fields.get('version')]);
      if (identities.has(key)) throw new Error('Ambiguous reference');
      identities.add(key);
    }
    const copy = structuredClone(sources);
    if (digest([revision, copy]) !== approvedHash) throw new Error('Reference snapshot drift');
    this.#snapshot = { revision, hash: approvedHash, sources: copy };
  }
  lookup(query: string) {
    const { revision, sources, hash } = this.#snapshot;
    return { revision, hash, external: true, status: 'unverified',
      results: query.trim() ? sources.filter(s => s.text.includes(query)).map(s => ({ id: s.id, version: s.version, source: s.source, text: s.text, digest: digest(s) })) : [] };
  }
}
