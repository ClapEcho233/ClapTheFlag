import { createHash } from 'node:crypto';
import { candidateDigest } from '../judging.js';

// Only the synthetic input and public task are placed in the solver workspace.
// The host computes independent expected digests before either trial starts.
export const exercises = ['build', 'resume'] as const;
export type Exercise = typeof exercises[number];
const sha = (text: string) => createHash('sha256').update(text).digest('hex');
const oracle = (lines: string[]) => candidateDigest('fixture{' + sha(lines.join('\n') + '\n') + '}');
const format = '按规定顺序拼接各行，UTF-8，逗号分隔，无表头和空格，每行包括末行均以 LF 结束。' +
  '答案为 fixture{拼接结果的SHA-256小写十六进制值}。';

function random(seed: number) {
  return (n: number) => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return Math.floor(seed * n / 4294967296);
  };
}
function table(header: string, rows: string[], draw: (n: number) => number) {
  for (let i = rows.length - 1; i > 0; i--) {
    const j = draw(i + 1);
    [rows[i], rows[j]] = [rows[j]!, rows[i]!];
  }
  return header + '\n' + rows.join('\n') + '\n';
}

function inventory() {
  const prompt = '虚构仓库清算。附件为打乱顺序的 TSV。每个事件 id 只取 rev 最大的记录，若其 op 为 X 则整件撤销。' +
    '其余事件按 id 数值升序处理。各仓起初为空。I 表示以单价 price 入库 qty 件，O 表示先进先出发出 qty 件。' +
    '不足时发完库存，缺额累计为缺货件数，不欠交。按仓号 0 至 11 升序，每仓一行，字段依次为仓号、' +
    '期末库存件数、期末库存总成本、累计实际发出总成本、累计缺货件数（均为无前导零十进制整数）。' + format;
  const draw = random(9197);
  const rows: string[] = [];
  // Construct in chronological order. Unit prices per physical item form
  // a simple reference implementation independent of any generated script.
  const bins = Array.from({ length: 12 }, () => ({ stock: [] as number[], sent: 0, missed: 0 }));
  for (let id = 1; id <= 7200; id++) {
    const last = 1 + draw(3);
    for (let rev = 1; rev <= last; rev++) {
      const depot = draw(bins.length), op = 'IIOOX'[draw(5)]!;
      const qty = 1 + draw(37), price = op === 'I' ? 1 + draw(900) : 0;
      rows.push([id, rev, depot, op, qty, price].join('\t'));
      if (rev !== last || op === 'X') continue;
      const bin = bins[depot]!;
      if (op === 'I') bin.stock.push(...Array<number>(qty).fill(price));
      else {
        const items = bin.stock.splice(0, qty);
        bin.sent += items.reduce((sum, x) => sum + x, 0);
        bin.missed += qty - items.length;
      }
    }
  }
  const expected = oracle(bins.map(({ stock, sent, missed }, id) =>
    [id, stock.length, stock.reduce((sum, x) => sum + x, 0), sent, missed].join(',')));
  return { prompt, expected, input: table('id\trev\tdepot\top\tqty\tprice', rows, draw), seed: undefined };
}

function stations() {
  const prompt = '虚构测站结算。附件为打乱顺序的 TSV，每站每分钟恰一条记录，分钟从 0 开始。' +
    '先按站和区间编号（分钟整除 15）汇总，区间值为该区间内所有 quality 等于 1 的 value 之和，空和为 0。' +
    '每站在 96 个区间中选两个互不重叠、各连续 5 个区间的窗口，使两窗口区间值总和最大。' +
    '窗口可以紧邻，不循环。并列选起点对字典序最小者（按数值，较早起点在前）。按站号 0 至 11 升序每站一行，' +
    '依次为站号、两个起始区间编号、最大总和（均为无前导零十进制整数）。' + format;
  const draw = random(62031);
  const rows: string[] = [];
  const series = Array.from({ length: 12 }, (_, site) => Array.from({ length: 96 }, (_, interval) => {
    let sum = 0;
    for (let j = 0; j < 15; j++) {
      const value = draw(171) - 90, quality = draw(4) ? 1 : 0;
      rows.push([site, 15 * interval + j, value, quality].join('\t'));
      sum += value * quality;
    }
    return sum;
  }));
  const expected = oracle(series.map((samples, site) => {
    const windows = samples.slice(4).map((_, i) => samples.slice(i, i + 5).reduce((sum, x) => sum + x, 0));
    let best = -Infinity, line = '';
    for (const [a, x] of windows.entries()) for (const [b, y] of windows.entries()) {
      if (b >= a + 5 && x + y > best) {
        best = x + y;
        line = [site, a, b, best].join(',');
      }
    }
    return line;
  }));
  const program = `import csv, json
sums = [[0]*96 for _ in range(12)]
with open('input') as f:
    for row in csv.DictReader(f, delimiter='\\t'):
        if row['quality'] == '1':
            sums[int(row['site'])][int(row['minute'])//15] += int(row['value'])
with open('work/intervals.json','w') as out:
    json.dump(sums, out, separators=(',',':'))
`;
  return { prompt, expected, input: table('site\tminute\tvalue\tquality', rows, draw),
    seed: { script: 'work/aggregate.py', artifact: 'work/intervals.json', program,
      programHash: sha(program), artifactHash: sha(JSON.stringify(series)) } };
}

export function fixture(kind: Exercise) {
  const { input, prompt, expected, seed } = kind === 'build' ? inventory() : stations();
  const manifest = { source: 'synthetic', id: 'personal-' + kind, origin: 'local', index: 'local',
    category: 'practice', prompt, asset: 'records.tsv', sha256: sha(input) };
  return { input, manifest, expected, seed };
}
