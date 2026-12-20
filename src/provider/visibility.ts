import type { TraceCitation } from '../evidence/traces.js';
import type { OutputSlot } from './output.js';

type Range = { start: number; bytes: Buffer };
type Source = Pick<TraceCitation, 'traceId' | 'version' | 'field'>;
const key = (t:Source) => JSON.stringify([t.traceId,t.version,t.field]);

// Per binding, replaced on each main send. This is only an equality test
// against already permitted hits, never a source of text or access rights.
export class DirectHistory {
  #ranges = new Map<string,Range[]>();
  #prompt: Range;
  constructor(prompt: string) { this.#prompt = { start:0, bytes:Buffer.from(prompt) }; }
  reset() { this.#ranges.clear(); }

  #add(ref:Source, text:string, start=0) {
    if (!ref.traceId || !ref.version || typeof text !== 'string') return;
    const k = key(ref);
    if (!this.#ranges.has(k)) this.#ranges.set(k,[]);
    this.#ranges.get(k)!.push({start,bytes:Buffer.from(text)});
  }

  // The slot has already gone through the final wire fitting step. An
  // unrecognised format is not proof of visibility. Never expand a fold.
  add(name:string, args:Record<string,unknown>, slot:OutputSlot) {
    let item;
    try { item = JSON.parse('content' in slot ? slot.content : slot.output); } catch { return; }
    if (!item || typeof item !== 'object') return;
    if (name === 'ask_memory') {
      for (const c of item.slices ?? []) this.#add(c,c.quote,c.start);
    } else if (name === 'read_trace' && item.status === 'ok' && Number.isSafeInteger(item.start)) {
      this.#add(item,item.text,item.start);
    } else if (name === 'run_command' || name === 'ctf_material') {
      const { traceId,version } = item;
      this.#add({traceId,version,field:'arguments'},JSON.stringify(args));
      if (item.field !== 'result') return;
      if (!item.partial) this.#add(item,item.result);
      else for (const part of item.samples ?? [item.head,item.middle,item.tail]) {
        if (part && Number.isSafeInteger(part.start)) this.#add(item,part.text,part.start);
      }
    }
  }

  covers = (hit:TraceCitation,inline:boolean) => {
    const spans = inline && hit.field==='result' ? [this.#prompt] : this.#ranges.get(key(hit));
    return spans?.some(({start,bytes})=> start<=hit.start && hit.end<=start+bytes.length &&
      bytes.subarray(hit.start-start,hit.end-start).equals(Buffer.from(hit.quote))) ?? false;
  };
}
