import { byteSpan, PAGE_BYTES } from '../evidence/traces.js';
import { MODE_PLACEHOLDER } from '../evidence/capture.js';
import type { OutputExperiment } from './output-mode.js';
import { blockLayout, layout, regions, wireSize } from './structure.js';
import { isDeepStrictEqual } from 'node:util';

export type OutputSlot = { content: string } | { output: string };
export type OutputTrial = {slot:OutputSlot;original:string;prior:boolean;name:string};
export type OutputPage = { index: number; bytes: number } &
  ({ start: number; end: number } | { folds: number });

function write(slot: OutputSlot, text: string) {
  if ('content' in slot) slot.content = text;
  else slot.output = text;
}

// Both copies start with the same verified raw results. Compare only the
// final display after all paging, including the cap on replayed materials.
export function onlyShorterPages(before:OutputTrial[],after:OutputTrial[]) {
  const text=({slot}:OutputTrial)=>'content' in slot?slot.content:slot.output;
  return before.length===after.length && before.every((old,i)=>{
    const next=after[i]!;
    if(old.name!==next.name || old.prior!==next.prior || old.original!==next.original)return false;
    const a=text(old),b=text(next);
    if(a===b)return true;
    if(!old.prior || a===old.original || b===old.original || wireSize(b)>=wireSize(a))return false;
    // A rendered page always comes from fitOutputs, fitMaterialReplay or
    // fitFileOutputs. The same source, version and call are pinned above.
    const x=JSON.parse(a),y=JSON.parse(b);
    if(old.name==='ctf_material' || old.name==='run_command')
      return !!x.omitted && !!y.omitted && y.omitted.start<=x.omitted.start && y.omitted.end>=x.omitted.end;
    if(old.name!=='read_file' && old.name!=='list_files')return false;
    const from=JSON.parse(x.result),to=JSON.parse(y.result);
    if(old.name==='read_file')return from.start===to.start && from.end>=to.end && from.text.startsWith(to.text);
    return from.offset===to.offset && from.next>=to.next &&
      isDeepStrictEqual(from.files.slice(0,to.files.length),to.files);
  });
}

// Run after required paging. Only shorten a prior, validated material result.
// Never replace a smaller legal view or reveal part of a previously omitted gap.
export function fitMaterialReplay(slot: OutputSlot, original: string, index: number) {
  const {result,...meta}=JSON.parse(original);
  if (typeof result!=='string' || !result.isWellFormed() || !meta.traceId ||
      !Number.isSafeInteger(meta.version) || meta.version<1 || meta.field!=='result' || meta.partial) return;
  const source=Buffer.from(result), bytes=source.length;
  if (bytes<=PAGE_BYTES) return;
  const head=byteSpan(source,0,Math.ceil(PAGE_BYTES/2));
  const tail=byteSpan(source,bytes-Math.floor(PAGE_BYTES/2),bytes);
  const omitted={start:head.end,end:tail.start};
  const text=JSON.stringify({...meta,bytes,partial:true,head,tail,omitted,read:'read_trace'});
  const current='content' in slot?slot.content:slot.output;
  if (wireSize(text)>=wireSize(current)) return;
  if (current!==original) {
    const gap=JSON.parse(current).omitted;
    if (!gap || omitted.start>gap.start || omitted.end<gap.end) return;
  }
  write(slot,text);
  return {index,bytes,...omitted};
}

// Slots are freshly built wire fields, already matched against the original
// tool digests. Never modify Pi's history, the archived bytes or a tool call.
export function fitOutputs(slots: OutputSlot[], excess: number, structured: OutputExperiment = false, lastTurn = true, minimum = false): OutputPage[] {
  if (excess <= 0 || (!structured && !lastTurn)) return [];
  const candidates = slots.flatMap((slot, index) => {
    const raw = 'content' in slot ? slot.content : slot.output;
    const { result, ...meta } = JSON.parse(raw);
    if (typeof result !== 'string' || !result.isWellFormed() || !meta.traceId ||
        !Number.isSafeInteger(meta.version) || meta.field !== 'result') return [];
    const bytes = Buffer.from(result);
    const page = { index, bytes: bytes.length };
    const base = { ...meta, bytes: bytes.length, partial: true };
    const shape = structured ? layout(bytes) : undefined;
    const size = wireSize(raw);
    function view(text: string, pages: OutputPage[], valid = true) {
      return { text, pages, size: wireSize(text), valid };
    }
    function exact(parts: NonNullable<typeof shape>['parts'], folds: number) {
      return view(JSON.stringify({ ...base, lines: shape!.lines, lossless: true, parts, read: 'read_trace' }),
        [{ ...page, folds }]);
    }
    let folded = shape?.folds ? exact(shape.parts, shape.folds) : undefined;
    if (shape && typeof structured === 'string' && structured !== 'runs') {
      const blocks = blockLayout(bytes);
      if (blocks.folds) {
        const alternative = exact(blocks.parts, blocks.folds);
        if (!folded || alternative.size < folded.size) folded = alternative;
      }
    }
    function regionalView(limit: number) {
      if (!shape || (structured !== 'regions' && structured !== 'early')) return;
      const sample = regions(bytes);
      let low = 0, high = bytes.length, best;
      while (low + 1 < high) {
        const radius = Math.floor((low + high) / 2);
        const result = sample(radius);
        const trial = view(JSON.stringify({ ...base, ...result, read: 'read_trace' }),
          result.omittedRanges.map(gap => ({ ...page, ...gap })));
        if (trial.size > limit) high = radius;
        else {
          low = radius;
          if (trial.pages.length && result.samples.every(s => s.text.length)) best = trial;
        }
      }
      return best;
    }
    function render(keep: number, sample = false) {
      const width = sample ? Math.floor(keep / 3) : 0;
      const head = byteSpan(bytes, 0, Math.ceil((keep - width) / 2));
      const tail = byteSpan(bytes, bytes.length - Math.floor((keep - width) / 2), bytes.length);
      if (sample) {
        const from = Math.floor((bytes.length - width) / 2);
        const middle = byteSpan(bytes, from, from + width);
        const omittedRanges = [{ start: head.end, end: middle.start }, { start: middle.end, end: tail.start }];
        return view(JSON.stringify({ ...base, lines: shape!.lines, head, middle, tail, omittedRanges,
          read: 'read_trace' }), omittedRanges.map(gap => ({ ...page, ...gap })),
          !!(head.text && middle.text && tail.text) && omittedRanges.every(gap => gap.start < gap.end));
      }
      const omitted = { start: head.end, end: tail.start };
      return view(JSON.stringify({ ...base, head, tail, omitted, read: 'read_trace' }), [{ ...page, ...omitted }]);
    }
    const min = render(0);
    const saving = size - min.size;
    const gain = folded ? Math.max(0, size - folded.size) : 0;
    return saving > 0 ? [{ slot, render, min, saving, length: bytes.length, sample: !!shape && structured === true, regionalView,
      folded, gain, fullCost: saving - gain }] : [];
  });

  if (minimum) {
    for (const c of candidates) write(c.slot,c.min.text);
    return [];
  }
  // Try reversible folds before dropping any history. Commit only if the
  // complete transcript fits, starting with the largest actual wire savings.
  const pages: OutputPage[] = [];
  const exact = candidates.filter(c => c.gain > 0).sort((a, b) => b.gain - a.gain);
  if (exact.reduce((n, c) => n + c.gain, 0) >= excess) {
    for (const { slot, folded, gain } of exact) {
      write(slot, folded!.text);
      pages.push(...folded!.pages);
      excess -= gain;
      if (excess <= 0) break;
    }
    return pages;
  }
  if (!lastTurn && structured !== 'early') return [];
  const edits: { slot: OutputSlot; text: string }[] = [];
  let extra = candidates.reduce((n, c) => n + c.saving, -excess);
  if (extra < 0) return []; // Even the required metadata does not fit.
  // Keep small results whole. Share the remaining serialized space among
  // larger fields, including their actual escaping and range markers.
  // Charge a reversible representation before distributing the surplus.
  candidates.sort((a, b) => a.fullCost - b.fullCost);
  for (const [i, { slot, render, min, saving, length, sample, folded, regionalView }] of candidates.entries()) {
    const share = Math.floor(extra / (candidates.length - i));
    if (saving <= share) { extra -= saving; continue; }
    const limit = min.size + share;
    function fit(sample: boolean) {
      let best = min, low = 0, high = length;
      while (low + 1 < high) {
        const mid = Math.floor((low + high) / 2);
        const trial = render(mid, sample);
        if (trial.size <= limit) { best = trial; low = mid; }
        else high = mid;
      }
      return best.valid && (!sample || low > 0) ? best : undefined;
    }
    const preview = folded && folded.size <= limit ? folded : regionalView(limit);
    // Never sacrifice history for an incomplete early attempt. If even one
    // result cannot support the regional view, retry after whole-turn removal.
    if (!lastTurn && !preview) return [];
    const best = preview ?? ((sample && fit(true)) || fit(false)!);
    extra -= best.size - min.size;
    edits.push({ slot, text: best.text });
    pages.push(...best.pages);
  }
  for (const { slot, text } of edits) write(slot, text);
  return pages;
}

// One cut per Unicode scalar or complete replacement. Display length can
// grow or shrink independently of the cursor in the immutable file.
function fileCuts(page: { start: number; end: number; text: string; displayBytes: number; redactions: [number, number][] }) {
  const cuts: { index: number; end: number; bytes: number; hidden: number }[] = [];
  let index = 0, end = page.start, bytes = 0, hidden = 0;
  while (index < page.text.length) {
    const next = page.redactions[hidden];
    if (next && next[0] === end) {
      if (next[1] <= end || !page.text.startsWith(MODE_PLACEHOLDER, index)) return;
      end = next[1];
      index += MODE_PLACEHOLDER.length;
      bytes += MODE_PLACEHOLDER.length;
      hidden++;
    } else {
      const scalar = String.fromCodePoint(page.text.codePointAt(index)!);
      const size = Buffer.byteLength(scalar);
      index += scalar.length;
      end += size;
      bytes += size;
    }
    cuts.push({ index, end, bytes, hidden });
  }
  if (end === page.end && bytes === page.displayBytes && hidden === page.redactions.length) return cuts;
}

// File replies contain structured JSON with versioned cursors. Never
// substitute a trace citation or split the JSON envelope.
export function fitFileOutputs(slots: OutputSlot[], excess: number) {
  if (excess <= 0) return;
  const candidates = slots.flatMap(slot => {
    const raw = 'content' in slot ? slot.content : slot.output;
    let outer, value;
    try { outer = JSON.parse(raw); value = JSON.parse(outer.result); } catch { return []; }
    if (outer.exit !== 0 || !value) return [];
    const bytes = typeof value.text === 'string' && value.version ? Buffer.from(value.text) : undefined;
    const list = Array.isArray(value.files) && value.snapshot;
    const mapped = bytes && Array.isArray(value.redactions);
    const cuts = mapped ? fileCuts(value) : undefined;
    if ((!bytes && !list) || (mapped ? !cuts : bytes && bytes.length !== value.end - value.start)) return [];
    const length = cuts?.length ?? bytes?.length ?? value.files.length;
    const render = (count: number) => {
      if (cuts) {
        const cut = cuts[count - 1]!;
        const row = { ...value, text: value.text.slice(0, cut.index), end: cut.end, displayBytes: cut.bytes,
          redactions: value.redactions.slice(0, cut.hidden), partial: true, read: 'read_file' };
        return JSON.stringify({ ...outer, result: JSON.stringify(row) });
      }
      const span = bytes && byteSpan(bytes, 0, count);
      const row = span ? { ...value, text: span.text, end: value.start + span.end, partial: true, read: 'read_file' }
        : { ...value, files: value.files.slice(0, count), next: value.offset + count, partial: true, read: 'list_files' };
      return JSON.stringify({ ...outer, result: JSON.stringify(row) });
    };
    if (!length) return [];
    const first = bytes && !cuts ? Buffer.byteLength(String.fromCodePoint(value.text.codePointAt(0))) : 1;
    const min = render(first), capacity = wireSize(raw) - wireSize(min);
    return capacity > 0 ? [{ slot, render, first, length, min, capacity }] : [];
  }).sort((a, b) => a.capacity - b.capacity);
  let left = Math.max(0, candidates.reduce((n, c) => n + c.capacity, 0) - excess);
  for (const [i, c] of candidates.entries()) {
    const share = Math.floor(left / (candidates.length - i));
    if (c.capacity <= share) { left -= c.capacity; continue; }
    const base = wireSize(c.min);
    let best = c.min, lo = c.first, hi = c.length;
    while (lo + 1 < hi) {
      const mid = Math.floor((lo + hi) / 2);
      const text = c.render(mid);
      if (wireSize(text) <= base + share) { best = text; lo = mid; }
      else hi = mid;
    }
    left -= wireSize(best) - base;
    write(c.slot, best);
  }
}
