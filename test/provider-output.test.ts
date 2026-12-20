import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fitOutputs } from '../src/provider/output.js';
import { measure } from '../src/provider/plan.js';

const wrap = (result: string) => JSON.stringify({ traceId: 'sample', version: 3, field: 'result',
  exit: 7, reason: 'output_limit', result });
const original = '文📝\0"\\'.repeat(4000);

test('T06 T07 output that fits stays byte-identical; impossible metadata fails closed', () => {
  for (const excess of [0, -1, 10 ** 6]) {
    const slots = [{ content: wrap(original) }];
    assert.deepEqual(fitOutputs(slots, excess), []);
    assert.equal(slots[0]!.content, wrap(original));
  }
});

for (const excess of [1, 85000]) {
  test('T06 T07 split complete UTF-8 spans, retain small siblings and original error / ' + excess, () => {
    const small = { output: wrap('normal'.repeat(80)) };
    const left = { content: wrap(original) }, right = { output: wrap(original) };
    const slots = [left, small, right];
    const before = measure(slots);
    const pages = fitOutputs(slots, excess);
    assert.ok(pages.length > 0);
    if (excess === 85000) assert.deepEqual(pages.map(p => p.index), [0, 2]);
    assert.ok(measure(slots) <= before - excess);
    assert.equal(small.output, wrap('normal'.repeat(80)));
    for (const [index, text] of [[0, left.content], [2, right.output]] as const) {
      if (!pages.some(page => page.index === index)) {
        assert.equal(text, wrap(original));
        continue;
      }
      const { traceId, version, exit, reason, partial, bytes, head, tail, omitted } = JSON.parse(text);
      assert.deepEqual([traceId, version, exit, reason, partial, bytes],
        ['sample', 3, 7, 'output_limit', true, Buffer.byteLength(original)]);
      assert.deepEqual([head.start, head.end, tail.start, tail.end], [0, omitted.start, omitted.end, bytes]);
      assert.ok(head.text && tail.text && omitted.start < omitted.end);
      const mid = Buffer.from(original).subarray(omitted.start, omitted.end);
      assert.equal(head.text + mid.toString() + tail.text, original);
    }
  });
}

const marker = '北站 07:30\r\n';
const row = '\0'.repeat(12) + ' east\r\n';
const journal = row.repeat(1300) + marker + row.repeat(1600);

test('T45 T46 baseline loses an interior record on overflow but passes a short control unchanged', () => {
  for (const value of [journal, row + marker + row]) {
    const slots = [{ content: wrap(value) }];
    const before = measure(slots);
    const pages = fitOutputs(slots, before - 100000);
    assert.ok(measure(slots) <= 100000);
    if (value === journal) {
      assert.equal(pages.length, 1);
      const { head, tail, omitted } = JSON.parse(slots[0]!.content);
      assert.ok(!head.text.includes(marker) && !tail.text.includes(marker));
      const start = Buffer.byteLength(row) * 1300;
      assert.ok(omitted.start <= start && omitted.end >= start + Buffer.byteLength(marker));
    } else {
      assert.deepEqual(pages, []);
      assert.equal(slots[0]!.content, wrap(value));
    }
  }
});

test('T45 T46 exact runs preserve differences, offsets, CRLF and repeated Unicode without inference', () => {
  for (const value of [journal, '📝'.repeat(5400) + marker + '\0'.repeat(5000),
    'x\r\n'.repeat(900) + 'x\n'.repeat(800) + 'x']) {
    const slots = [{ output: wrap(value) }];
    const pages = fitOutputs(slots, measure(slots) - 1800, true, false);
    assert.ok(measure(slots) <= 1800);
    const { traceId, version, field, parts, lines, lossless, exit, reason } = JSON.parse(slots[0]!.output);
    assert.deepEqual([traceId, version, field, lossless, exit, reason], ['sample', 3, 'result', true, 7, 'output_limit']);
    assert.equal(lines, value.split('\n').length - Number(value.endsWith('\n')));
    const raw = Buffer.from(value);
    let cursor = 0;
    for (const part of parts) {
      assert.equal(part.start, cursor);
      const text = part.text ?? part.unit.repeat(part.repeat);
      assert.equal(text, raw.toString('utf8', part.start, part.end));
      cursor = part.end;
    }
    assert.equal(cursor, raw.length);
    assert.deepEqual(pages, [{ index: 0, bytes: raw.length, folds: 2 }]);
    if (value === journal) {
      assert.deepEqual(parts.map((p: { repeat?: number }) => p.repeat), [1300, undefined, 1600]);
      assert.equal(parts[1].text, marker);
    }
  }
});

test('T06 T07 experiment is inert within the window, skips one-page folds and cannot evict history', () => {
  for (const size of [1999, 2000, 2001]) {
    const slots = [{ content: wrap('\0'.repeat(size)) }];
    const copy = structuredClone(slots);
    assert.deepEqual(fitOutputs(slots, 0, true), []);
    assert.deepEqual(slots, copy);
    assert.deepEqual(fitOutputs(slots, 999999, true), []);
    assert.deepEqual(slots, copy);
    assert.equal(fitOutputs(slots, 1, true, false).length, Number(size > 2000));
    if (size <= 2000) assert.deepEqual(slots, copy);
  }
});

test('T06 T07 T46 mixed slots preserve the short sibling and describe both actual UTF-8 gaps', () => {
  const raw = Buffer.from(original + marker + original);
  const small = { content: wrap(marker) };
  const slots = [{ content: wrap(journal) }, small, { content: wrap(raw.toString()) }];
  const before = structuredClone(slots);
  const excess = measure(slots) - 20000;
  assert.deepEqual(fitOutputs(slots, excess, true, false), []);
  assert.deepEqual(slots, before);
  const pages = fitOutputs(slots, excess, true);
  assert.ok(measure(slots) <= 20000);
  assert.equal(small.content, wrap(marker));
  assert.ok(JSON.parse(slots[0]!.content).lossless);
  const { head, middle, tail, omittedRanges } = JSON.parse(slots[2]!.content);
  assert.ok(middle.text.includes(marker));
  for (const { start, end, text } of [head, middle, tail]) {
    assert.ok(text && !text.includes('�'));
    assert.equal(text, raw.toString('utf8', start, end));
  }
  assert.deepEqual(omittedRanges, [{ start: head.end, end: middle.start }, { start: middle.end, end: tail.start }]);
  assert.deepEqual(pages.filter(p => p.index === 2), omittedRanges.map((gap: object) => ({ index: 2, bytes: raw.length, ...gap })));
});

test('T07 a narrow window falls back to the original two spans, without empty samples', () => {
  const baseline = [{ content: wrap(original) }];
  const other = structuredClone(baseline);
  const excess = measure(baseline) - 355;
  assert.equal(fitOutputs(baseline, excess).length, 1);
  assert.equal(fitOutputs(other, excess, true).length, 1);
  assert.deepEqual(other, baseline);
});

test('T45 offset control exposes the tradeoff of sampling a non-repeating result', () => {
  const chunk = '文📝\0"\\'.repeat(1000);
  const value = chunk + marker + chunk.repeat(3);
  const bytes = Buffer.from(value);
  const start = Buffer.byteLength(chunk);
  const end = start + Buffer.byteLength(marker);
  for (const structured of [false, true]) {
    const slots = [{ content: wrap(value) }];
    const excess = Math.floor(measure(slots) * 0.4);
    fitOutputs(slots, excess, structured);
    const result = JSON.parse(slots[0]!.content);
    assert.equal(result.head.text.includes(marker), !structured);
    if (structured) {
      assert.ok(result.omittedRanges[0].start <= start && result.omittedRanges[0].end >= end);
      assert.equal(bytes.toString('utf8', start, end), marker);
    }
  }
});

const stanza = 'a\0\t\r\n乙📝\n';
const blocks = stanza.repeat(501) + marker + stanza.repeat(607) + '末尾\r';

test('T46 adjacent different lines form blocks missed by the line and character experiment', () => {
  const slots = [{ content: wrap(blocks) }];
  const copy = structuredClone(slots);
  assert.deepEqual(fitOutputs(slots, measure(slots) - 1400, true, false), []);
  assert.deepEqual(slots, copy);
  assert.equal(fitOutputs(slots, measure(slots) - 1400, true).length, 2);
  assert.ok(!slots[0]!.content.includes('北站'));
});

test('T46 block folding retains exact order, repeat counts and controls across line boundaries', () => {
  for (const unit of [stanza, 'ab\u200b \t📝\0', '\r\n\uFEFF📝\t\n']) {
    const value = unit.repeat(501) + marker + unit.repeat(607) + '末尾\r';
    const slots = [{ content: wrap(value) }];
    assert.deepEqual(fitOutputs(slots, measure(slots) - 1400, 'blocks', false),
      [{ index: 0, bytes: Buffer.byteLength(value), folds: 2 }]);
    const { parts, lossless } = JSON.parse(slots[0]!.content);
    assert.equal(lossless, true);
    const raw = Buffer.from(value);
    let offset = 0;
    for (const [index, part] of parts.entries()) {
      assert.equal(part.start, offset);
      assert.equal(part.repeat, [501, undefined, 607, undefined][index]);
      const text = part.text ?? part.unit.repeat(part.repeat);
      assert.deepEqual(Buffer.from(text), raw.subarray(part.start, part.end));
      offset = part.end;
    }
    assert.equal(offset, raw.length);
    assert.equal(parts[1].text, marker);
    assert.ok(measure(slots) <= 1400);
  }
});

test('T45 T46 regional statistics point at width changes while samples also cover frequent rows', () => {
  const rows = Array.from({ length: 2500 }, (_, i) => 'common-' + String(i).padStart(4, '0') + '\t\0\n');
  const start = Buffer.byteLength(rows.slice(0, 847).join(''));
  rows.splice(847, 0, '!' + marker);
  const value = rows.join('');
  const slots = [{ content: wrap(value) }];
  const excess = measure(slots) - 5000;
  const copy = structuredClone(slots);
  assert.deepEqual(fitOutputs(slots, excess, 'regions', false), []);
  assert.deepEqual(slots, copy);
  const gaps = fitOutputs(slots, excess, 'regions');
  assert.ok(gaps.length && measure(slots) <= 5000);
  const { statistics, samples, omittedRanges } = JSON.parse(slots[0]!.content);
  assert.deepEqual(statistics.widthChanges, { count: 2, first: start, last: start + Buffer.byteLength('!' + marker) });
  assert.equal(statistics.differences.count, rows.length - 1);
  assert.equal(statistics.lines, rows.length);
  assert.ok(samples.some((s: { text: string }) => s.text.includes(marker)));
  assert.ok(samples.every((s: { text: string }) => s.text.includes('common-')));
  const raw = Buffer.from(value);
  for (const [i, span] of samples.entries()) {
    assert.equal(span.text, raw.toString('utf8', span.start, span.end));
    assert.equal(span.start, i ? omittedRanges[i - 1].end : 0);
    assert.equal(span.end, omittedRanges[i]?.start ?? raw.length);
  }
  assert.deepEqual(fitOutputs(copy, excess, 'early', false), gaps);
  assert.deepEqual(copy, slots);
});

test('T07 T46 high entropy and tiny space retain conservative fallbacks, with no partial early edits', () => {
  let seed = 123;
  const value = Array.from({ length: 50000 }, () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return String.fromCharCode(32 + (seed >>> 16) % 95);
  }).join('');
  for (const limit of [300, 1080, 17000]) {
    const slots = [{ content: wrap(blocks) }, { content: wrap(value) }];
    const copy = structuredClone(slots);
    const excess = measure(slots) - limit;
    const pages = fitOutputs(slots, excess, 'early', false);
    if (!pages.length) assert.deepEqual(slots, copy);
    if (limit < 17000) assert.equal(pages.length, 0);
    else {
      assert.ok(measure(slots) <= limit);
      const { samples, statistics } = JSON.parse(slots[1]!.content);
      assert.equal(statistics.lines, 1);
      assert.equal(samples.length, 5);
      for (const s of samples) assert.equal(s.text, value.slice(s.start, s.end));
    }
    const last = fitOutputs(copy, excess, 'regions');
    if (limit === 300) assert.equal(last.length, 0);
    else assert.ok(last.length && measure(copy) <= limit);
    if (limit === 1080) assert.ok(JSON.parse(copy[1]!.content).omitted);
  }
});

test('T31 CLI parses a single explicit output experiment and rejects unsupported variants', async () => {
  const { variants, outputOption, mode, experiment } = await import('../src/provider/output-mode.js');
  for (const value of [false, true, ...variants] as const) {
    const args = ['2'];
    if (value) args.push(value === true ? '--structured-output' : '--structured-output=' + value);
    assert.equal(outputOption(args), value);
    assert.deepEqual(args, ['2']);
    assert.equal(experiment(mode(value)), value);
  }
  assert.throws(() => outputOption(['--structured-output=unknown']));
});

test('W09 list_files cuts only at complete records and preserves the absolute snapshot cursor', async () => {
  const { fitFileOutputs } = await import('../src/provider/output.js');
  const files = Array.from({ length: 12 }, (_, i) => ({ path: 'work/x' + i, version: String(i).repeat(64) }));
  const output = JSON.stringify({ exit: 0, result: JSON.stringify({ files, snapshot: 'fixed', offset: 4 }) });
  const slots = [{ output }];
  fitFileOutputs(slots, 500);
  const page = JSON.parse(JSON.parse(slots[0]!.output).result);
  assert.equal(page.snapshot, 'fixed');
  assert.equal(page.next, page.files.length + 4);
  assert.ok(page.next > 4 && page.next < 16);
  assert.deepEqual(page.files, files.slice(0, page.next - 4));
  assert.ok(Buffer.byteLength(JSON.stringify(slots[0])) <= Buffer.byteLength(JSON.stringify({ output })) - 500);
});

test('A redacted UTF-8 pages cut at original offsets, including reads inside a hidden span', async () => {
  const { fileDisplay, MODE_PLACEHOLDER } = await import('../src/evidence/capture.js');
  const { fitFileOutputs } = await import('../src/provider/output.js');
  const prefix = '前📝\n', hidden = '"synthetic_value_📝"', suffix = ' \nsecret=2 日'.repeat(60);
  const start = Buffer.byteLength(prefix), bytes = Buffer.from(prefix + 'token=' + hidden + suffix);
  const a = start + 6, b = a + Buffer.byteLength(hidden);
  const page = (from: number, end: number) => fileDisplay(bytes, { start: from, end, text: bytes.toString('utf8', from, end) });
  assert.equal(page(a + 1, b - 1).text, MODE_PLACEHOLDER);
  assert.equal(page(start, a + 2).text, 'token=' + MODE_PLACEHOLDER);
  const original = page(start, bytes.length);
  assert.equal(original.text, 'token=' + MODE_PLACEHOLDER + suffix.replaceAll('secret=2', 'secret=' + MODE_PLACEHOLDER));
  const raw = JSON.stringify({ exit: 0, result: JSON.stringify({ version: 'v1', ...original }) });
  for (const excess of [1, 150, 1000, 2000]) {
    const slot = { content: raw };
    fitFileOutputs([slot], excess);
    const cut = JSON.parse(JSON.parse(slot.content).result);
    assert.ok(cut.partial && cut.start === start && cut.end < bytes.length);
    assert.equal(cut.displayBytes, Buffer.byteLength(cut.text));
    assert.ok(cut.end <= a || cut.end >= b);
    assert.equal(cut.text + page(cut.end, bytes.length).text, original.text);
    assert.equal(cut.text, page(start, cut.end).text);
  }
});
