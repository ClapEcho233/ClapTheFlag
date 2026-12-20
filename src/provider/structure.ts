import { byteSpan, PAGE_BYTES } from '../evidence/traces.js';

// All offsets address the retained, redacted UTF-8 field. A unit covers
// [start,end) exactly repeat times. Literals are contiguous source slices.
type Part = ReturnType<typeof byteSpan> | { start: number; end: number; unit: string; repeat: number };
export const wireSize = (text: string) => Buffer.byteLength(JSON.stringify(text));

const emptyStringCost = wireSize(JSON.stringify(''));
const minRunCost = wireSize(JSON.stringify({ start: 0, end: 0, unit: '', repeat: 2 }));
// Double JSON escaping costs at most seven bytes per source byte (NUL).
const maxEscapedByte = wireSize(JSON.stringify('\0')) - emptyStringCost;

function run(bytes: Buffer, start: number, next: number, end: number) {
  if (end === next || (end - start) * maxEscapedByte <= minRunCost) return;
  const unit = bytes.toString('utf8', start, next);
  const repeat = (end - start) / (next - start);
  const part = { start, end, unit, repeat };
  // Charge the new segment and a possible split of the surrounding literal.
  const cost = wireSize(JSON.stringify([part, { start: end, end, text: '' }]));
  if (cost >= repeat * (wireSize(JSON.stringify(unit)) - emptyStringCost)) return;
  return part;
}

export function layout(bytes: Buffer) {
  if (bytes.length <= PAGE_BYTES) return;
  const parts: Part[] = [];
  let cursor = 0, lines = 0, folds = 0;
  function literal(end: number) {
    if (end > cursor) parts.push(byteSpan(bytes, cursor, end));
    cursor = end;
  }
  function fold(start: number, next: number, end: number) {
    const part = run(bytes, start, next, end);
    if (!part) return false;
    literal(start);
    parts.push(part);
    cursor = end;
    folds++;
    return true;
  }
  // Match whole LF-terminated lines first (CR is data). In remaining
  // regions also handle long runs with no delimiters, including NULs.
  function characters(start: number, limit: number) {
    while (start < limit) {
      let next = start + 1;
      while (next < limit && (bytes[next]! & 0xc0) === 0x80) next++;
      const width = next - start;
      let end = next;
      if (width === 1) {
        while (end < limit && bytes[start] === bytes[end]) end++;
      } else {
        const unit = bytes.subarray(start, next);
        while (end + width <= limit && unit.equals(bytes.subarray(end, end + width))) end += width;
      }
      fold(start, next, end);
      start = end;
    }
  }
  for (let start = 0; start < bytes.length;) {
    const lf = bytes.indexOf(10, start);
    const next = lf < 0 ? bytes.length : lf + 1;
    const row = bytes.subarray(start, next);
    let end = next;
    while (end + row.length <= bytes.length && row.equals(bytes.subarray(end, end + row.length))) end += row.length;
    lines += (end - start) / row.length;
    if (!fold(start, next, end)) characters(start, end);
    start = end;
  }
  if (folds) literal(bytes.length);
  return { lines, folds, parts };
}

// Four bytes identify a candidate, never a match. Only compare at UTF-8
// boundaries. Stop speculative comparison after two full linear passes.
// A missed period costs compression, never changes the recovered bytes.
export function blockLayout(bytes: Buffer) {
  const previous = new Map<number, number>();
  const parts: Part[] = [];
  let cursor = 0, folds = 0, work = 2 * bytes.length;
  for (let i = 0; i + 4 <= bytes.length && work > 0; i++) {
    if ((bytes[i]! & 0xc0) === 0x80) continue;
    const key = bytes.readUInt32LE(i);
    let start = previous.get(key);
    previous.set(key, i);
    if (start === undefined || start < cursor) continue;
    const width = i - start;
    if (i + width > bytes.length) continue;
    let pos = i;
    while (pos < bytes.length && work-- > 0 && bytes[pos] === bytes[pos - width]) pos++;
    const repeat = Math.floor((pos - start) / width);
    if (repeat < 2) continue;
    // If an equally long rotation can start at a row boundary, keep
    // the preceding line ending with its literal instead of in the unit.
    if (start > 0 && bytes[start - 1] !== 10) {
      const spare = pos - (start + repeat * width);
      const lf = bytes.subarray(start, start + spare).indexOf(10);
      if (lf >= 0) start += lf + 1;
    }
    const end = start + repeat * width;
    const part = run(bytes, start, start + width, end);
    if (!part) {
      // Avoid comparing the same short run at every successive position.
      i = end - 1;
      continue;
    }
    if (cursor < start) parts.push(byteSpan(bytes, cursor, start));
    parts.push(part);
    folds++;
    cursor = end;
    i = end - 1;
  }
  if (folds && cursor < bytes.length) parts.push(byteSpan(bytes, cursor, bytes.length));
  return { parts, folds };
}

// Compare adjacent LF rows without normalization. Locations are offsets in
// the current row and are navigation aids, not evidence or relevance scores.
export function regions(bytes: Buffer) {
  const differences = { count: 0, first: null as number | null, last: null as number | null };
  const widthChanges = { ...differences };
  function record(group: typeof differences, offset: number) {
    group.first ??= offset;
    group.last = offset;
    group.count++;
  }
  let previous = 0, lines = 0, minBytes = bytes.length, maxBytes = 0;
  for (let start = 0; start < bytes.length;) {
    const lf = bytes.indexOf(10, start);
    const end = lf < 0 ? bytes.length : lf + 1;
    const length = end - start;
    if (start) {
      const width = start - previous;
      if (length !== width) record(widthChanges, start);
      let j = 0;
      while (j < Math.min(width, length) && bytes[previous + j] === bytes[start + j]) j++;
      if (j < Math.min(width, length) || width !== length) record(differences, start + j);
    }
    minBytes = Math.min(minBytes, length);
    maxBytes = Math.max(maxBytes, length);
    lines++;
    previous = start;
    start = end;
  }
  const statistics = { lines, minBytes, maxBytes, differences, widthChanges };
  // Retain the old endpoints and centre, bisect each gap, then cover
  // change boundaries as well. Equal-width, frequent rows keep coverage.
  const points = [0, 1, 2, 3, 4].map(n => Math.floor(n * bytes.length / 4));
  for (const { first, last } of [differences, widthChanges]) {
    if (first !== null && last !== null) points.push(first, last);
  }
  points.sort((a, b) => a - b);
  return (radius: number) => {
    const spans: { start: number; end: number }[] = [];
    for (const point of points) {
      const start = Math.max(0, point - radius), end = Math.min(bytes.length, point + radius);
      const prior = spans.at(-1);
      if (prior && start <= prior.end) prior.end = Math.max(prior.end, end);
      else spans.push({ start, end });
    }
    const samples = spans.map(s => byteSpan(bytes, s.start, s.end));
    const omittedRanges = samples.slice(1).map((s, i) => ({ start: samples[i]!.end, end: s.start }));
    return { statistics, samples, omittedRanges };
  };
}
