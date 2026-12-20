import { byteLength, byteSpan } from './traces.js';
import { DEFAULT_BUDGET } from './views.js';

// Spend at most one quarter of the standard brief on literal multi-line
// excerpts from one result. The normal fitter still prices every citation,
// source, condition and higher-priority record. No scoring of content.
export const regionBytes = Math.floor(DEFAULT_BUDGET * 3 / 4);
export function observationRanges(text: string, truncated: boolean, regional: boolean) {
  const first = text.split(/\r?\n/u, 1)[0]!;
  if (!regional || !text.trimEnd().includes('\n')) {
    return first.trim() && first.length <= 2000 && (!truncated || first.length !== text.length)
      ? [{ start:0, end:byteLength(first), quote:first }] : [];
  }
  const bytes = Buffer.from(text);
  const size = Math.floor(regionBytes / 3);
  const starts = bytes.length <= regionBytes ? [0] : [0, Math.floor((bytes.length - size)/2), bytes.length - size];
  return starts.flatMap(start => {
    const span = byteSpan(bytes,start,starts.length === 1 ? bytes.length : start + size);
    return span.text.trim() ? [{ start:span.start, end:span.end, quote:span.text }] : [];
  });
}
