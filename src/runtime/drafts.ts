import { randomUUID } from 'node:crypto';
import { archive, MAX_FIELD_BYTES, MODE_PLACEHOLDER } from '../evidence/capture.js';
import { PAGE_BYTES } from '../evidence/traces.js';
import type { Message } from '@earendil-works/pi-ai';

type Draft = { candidate:string; basis?:string; doubts?:string };
const text = (v:unknown):v is string => typeof v==='string' && !!v.trim() && v.isWellFormed();

// Owned by exactly one Pi branch. Do not serialize this object in a
// continuation, trace, work snapshot, handoff or diagnostic record.
export class Drafts {
  #items = new Map<string,Draft>();
  clear() { this.#items.clear(); }
  [Symbol.dispose]() { this.clear(); }
  resolve(id:unknown) { return typeof id==='string' ? this.#items.get(id)?.candidate : undefined; }
  contains(value:string) { return [...this.#items.values()].some(d=>d.candidate===value); }

  #note(raw:string) {
    if (/<\/?(?:think|analysis|reasoning)\b|-----BEGIN .*PRIVATE KEY/i.test(raw)) return MODE_PLACEHOLDER;
    for (const {candidate} of this.#items.values()) {
      if (raw.includes(candidate.trim())) return MODE_PLACEHOLDER;
    }
    const safe = archive(raw.replace(/(?:\b[\w.-]+)?\{[^}]*\}?/gu, MODE_PLACEHOLDER),PAGE_BYTES);
    return safe.state==='stored' && !safe.truncated ? safe.text : MODE_PLACEHOLDER;
  }

  execute(args:Record<string,unknown>) {
    const {action,candidate,basis,doubts,draftId} = args;
    if (action==='save') {
      if (!text(candidate) || [basis,doubts].some(v=>v!==undefined && (!text(v) || Buffer.byteLength(v)>PAGE_BYTES)))
        return {status:'invalid_draft'};
      const draft = {candidate, ...(text(basis) && {basis}), ...(text(doubts) && {doubts})};
      const id = randomUUID();
      // One existing archive field's worth of temporary storage per branch.
      if (Buffer.byteLength(JSON.stringify([...this.#items,[id,draft]]))>MAX_FIELD_BYTES)
        return {status:'draft_storage_full'};
      this.#items.set(id,draft);
      return {status:'saved',draftId:id};
    }
    if (action==='list') {
      const offset = args.offset ?? 0;
      if (typeof offset!=='number' || !Number.isSafeInteger(offset) || offset<0) return {status:'invalid_draft'};
      const ids = [...this.#items.keys()];
      const page = ids.slice(offset,offset+Math.floor(PAGE_BYTES/40));
      return {status:'listed',ids:page,...(offset+page.length<ids.length && {next:offset+page.length})};
    }
    const draft = text(draftId) && this.#items.get(draftId);
    if (!draft) return {status:'draft_unavailable'};
    if (action==='discard') {
      this.#items.delete(draftId);
      return {status:'discarded'};
    }
    if (action==='compare' && text(candidate)) return {status:'compared',same:candidate===draft.candidate};
    if (action==='read') return {status:'draft',draftId,
      ...(draft.basis && {basis:this.#note(draft.basis)}), ...(draft.doubts && {doubts:this.#note(draft.doubts)})};
    return {status:'invalid_draft'};
  }
}

// Inspect only the current local transcript. Never retain command contents,
// candidate values, IDs, or even digests. A matching output can be an echo.
function previousCommands(messages:Message[], candidate:string) {
  const literal = new Set<string>();
  let successful = 0, outputMatches = 0, withLiteralInput = 0;
  for (const m of messages) {
    if (m.role==='assistant') for (const c of m.content) {
      if (c.type==='toolCall' && c.name==='run_command' &&
          [c.arguments.code,...(Array.isArray(c.arguments.args)?c.arguments.args:[])]
            .some(s=>typeof s==='string' && s.includes(candidate))) literal.add(c.id);
    }
    if (m.role!=='toolResult' || m.toolName!=='run_command' || m.isError) continue;
    const first=m.content[0];
    if (first?.type!=='text') continue;
    try {
      const result=JSON.parse(first.text);
      if (result?.exit!==0 || result.reason!=null || typeof result.result!=='string') continue;
      successful++;
      if (literal.has(m.toolCallId)) withLiteralInput++;
      if (result.result.includes(candidate)) outputMatches++;
    } catch { /* No inference from a clipped or unstructured reply. */ }
  }
  return {successful,outputMatches,withLiteralInput};
}

export function candidateEvent(tool:'ctf_submit'|'ctf_draft', args:Record<string,unknown>,
  reply:string, messages:Message[], drafts?:Drafts) {
  // reply is produced locally by Drafts or the submission boundary.
  const {status,same}=JSON.parse(reply);
  const byId=tool==='ctf_submit' && Object.hasOwn(args,'draftId');
  const candidate=byId ? drafts?.resolve(args.draftId) : args.candidate;
  return {tool,status:String(status),
    ...(tool==='ctf_draft' && {action:['save','read','list','discard','compare'].find(a=>a===args.action),
      ...(status==='saved' && {basis:!!args.basis,doubts:!!args.doubts}),
      ...(typeof same==='boolean' && {same})}),
    ...(tool==='ctf_submit' && {byId, matchesDraft:text(candidate) && !!drafts?.contains(candidate)}),
    ...(text(candidate) && {priorCommands:previousCommands(messages,candidate)})};
}
export type CandidateEvent = ReturnType<typeof candidateEvent>;
