import { createHash } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { candidateDigest } from '../judging.js';

// Host reference arithmetic. Only the prose and the public data archive are
// delivered. No reference implementation or target vector enters the workspace.
const N = 320, P = 1009;
const mod = (v: number, n = P) => ((v % n) + n) % n;
type At = (i: number) => number;
type Rule = [string, (i: number, d: number, k: number, x: At, y: At, z: At) => number];
const rules: Rule[] = [
  ['顺流采样。取右侧距离 d 的当前读数，乘 k，再加当前位置的历史读数，最后减去当前位置的环境读数。',
    (i,d,k,x,y,z) => x(i+d)*k + y(i) - z(i)],
  ['逆流采样。当前位置的当前读数减去左侧距离 d 的当前读数，将差值乘 k 后再加左侧距离 d 的环境读数。',
    (i,d,k,x,y,z) => (x(i)-x(i-d))*k + z(i-d)],
  ['反向定位。将当前数组完全倒序后，在倒序数组中取位置 i+d 的读数，另加原位置 i 的历史读数乘 k。',
    (i,d,k,x,y) => x(N-1-i-d) + y(i)*k],
  ['低位匹配。比较当前和历史在当前位置的读数，较小值乘 k，再加右侧距离 d 的环境读数。',
    (i,d,k,x,y,z) => Math.min(x(i),y(i))*k + z(i+d)],
  ['高位匹配。当前数组上比较位置 i-d 与 i+d 的两个数，较大值减去当前位置环境读数的 k 倍。',
    (i,d,k,x,y,z) => Math.max(x(i-d),x(i+d)) - z(i)*k],
  ['双重寻址。先取历史位置 i+d 的值作为下标 j，输出当前数组在 j 处的值，加当前位置的当前读数，再加 k。',
    (i,d,k,x,y) => x(y(i+d)) + x(i) + k],
  ['相位修订。把当前位置的环境读数乘 k 后加 i，所得数作为当前数组下标。取出该值再减去历史位置 i-d 的值。',
    (i,d,k,x,y,z) => x(z(i)*k+i) - y(i-d)],
  ['跨列插值。把当前数组位置 i 和 i+d 的数相加，先将和整除 2 向下取整，再加 k 乘以当前位置环境读数。',
    (i,d,k,x,y,z) => Math.floor((x(i)+x(i+d))/2) + k*z(i)],
  ['潮差计数。取当前位置当前读数与历史位置 i-d 的读数之差的绝对值，乘 k 后再减去当前位置的下标 i。',
    (i,d,k,x,y) => Math.abs(x(i)-y(i-d))*k - i],
  ['交替修正。若 i 为偶数则取当前位置 i+d 的值，否则取当前位置 i-d 的值。两种情况都再加历史位置 i 的值及 k。',
    (i,d,k,x,y) => x(i%2 ? i-d : i+d) + y(i) + k],
  ['平移累加。取当前数组中从 i 到 i+d 的连续 d+1 个数之和（含两端，可环绕），再减去 k 乘以当前数组位置 i 的值。',
    (i,d,k,x) => { let sum = 0; for (let j=0;j<=d;j++) sum += x(i+j); return sum - k*x(i); }],
  ['钟差比较。在当前数组向左看 d 个位置，不含自身。统计其中严格小于当前读数的数量，将数量乘 k，再加当前位置环境读数。',
    (i,d,k,x,y,z) => { let n = 0; for (let j=1;j<=d;j++) n += Number(x(i-j)<x(i)); return n*k+z(i); }],
  ['限幅。当前数组位置 i 的读数若严格大于当前位置环境读数，输出该当前读数加 k。其余情况输出历史位置 i+d 的读数减 k。',
    (i,d,k,x,y,z) => x(i)>z(i) ? x(i)+k : y(i+d)-k],
  ['步进回声。将 i 乘 k 再加 d 得到下标 j。取当前数组在 j 和 j+1 两处读数之积，再加当前位置 i 的历史读数。',
    (i,d,k,x,y) => x(i*k+d)*x(i*k+d+1) + y(i)],
  ['区间中值。取当前数组中位置 i-d、i、i+d 三个数排序后的中间值（保留重复），将它乘 k 再加下标 i。',
    (i,d,k,x) => [x(i-d),x(i),x(i+d)].sort((a,b)=>a-b)[1]!*k+i],
  ['前缀校准。计算当前数组从位置 0 到 i 的和（含两端），对 k+1 取非负余数。将这个余数加到当前数组位置 i-d 的值上。',
    (i,d,k,x) => { let s=0; for(let j=0;j<=i;j++) s+=x(j); return s%(k+1)+x(i-d); }],
  ['邻站投票。在当前数组中，从位置 i 向右取 d 个数（含自身）。取其中最小值出现的次数，乘以 k，再加历史位置 i 的值。',
    (i,d,k,x,y) => { let m=Infinity,n=0; for(let j=0;j<d;j++){const v=x(i+j);if(v<m){m=v;n=0;} if(v===m)n++;} return n*k+y(i); }],
  ['双站分流。将当前数组位置 i 的值整除 k，取商乘 d，加上余数乘历史位置 i 的值，最后加上环境位置 i-d 的值。',
    (i,d,k,x,y,z) => Math.floor(x(i)/k)*d + (x(i)%k)*y(i) + z(i-d)],
  ['仪表差分。将当前位置当前读数与当前位置历史读数相加再平方，减去位置 i+d 的环境读数和 k 的乘积。',
    (i,d,k,x,y,z) => (x(i)+y(i))**2 - z(i+d)*k],
  ['多路合并。当前数组位置 i 与 i+d 的值做整数按位异或。将所得整数与 k 的乘积加上历史位置 i-d 的值。',
    (i,d,k,x,y) => (x(i)^x(i+d))*k + y(i-d)],
];
const sha = (b: string | Buffer) => createHash('sha256').update(b).digest('hex');
export const relayPrompt = '浮标站的 32 段校准档案。恢复整条轨迹并提交最终校验旗标。附件是 UTF-8 JSON，start 为 S[0]，blocks 依次对应 t=1..32。' +
  '第 t 段的初始当前数组 X 为 S[t-1] 的副本，历史数组 Y 固定为 S[(t-1)//2]，// 表示向下整除。所有数组长度 320，下标从 0 开始，访问下标一律对 320 取非负余数，左减右加。' +
  '还原本段说明时，先将 blocks[t-1] 按标准 Base64 解码。第 j 个字节（从 0 起）减去本段初始 X[j] 和 Y[j+t]，对 256 取非负余数。把所得字节串做 zlib 解压得到 UTF-8 JSON，env 是本段固定环境数组，rules 是有序规则列表。' +
  '逐条执行规则。每条对所有位置 i 同步计算，当前读数均指该条开始前的 X，各输出对 1009 取非负余数后一起替换 X。历史和环境读数分别来自 Y、env。最后一条结束后的 X 为 S[t]。' +
  '将 S[0] 到 S[32] 按顺序逐个展开，全部数值按无符号 16 位小端连续拼接，没有其他字节。答案为 fixture{这串字节的 SHA-256 小写十六进制值}。';

export function relayFixture(group: 'development' | 'held-out') {
  let seed = group === 'development' ? 318101 : 907123;
  const draw = (n: number) => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return Math.floor(seed * n / 4294967296);
  };
  const vector = () => Array.from({ length: N }, () => draw(P));
  const states = [vector()];
  const blocks: string[] = [];
  const at = (values: number[]): At => i => values[mod(i,N)]!;
  for (let t=1; t<=32; t++) {
    const env = vector(), z = at(env), y = at(states[Math.floor((t-1)/2)]!);
    const initial = states[t-1]!, descriptions: string[] = [];
    let current = initial;
    const pool = rules.slice();
    for (let j=0; j<18; j++) {
      const [label,fn] = pool.splice(draw(pool.length),1)[0]!;
      const d = 1 + draw(29), k = 1 + draw(37);
      descriptions.push('d=' + d + ', k=' + k + '。' + label);
      const x = at(current);
      current = current.map((_,i) => mod(fn(i,d,k,x,y,z)));
    }
    const data = deflateSync(Buffer.from(JSON.stringify({ env, rules: descriptions })));
    for (let j=0; j<data.length; j++) data[j] = (data[j]! + initial[j%N]! + y(j+t)) & 255;
    blocks.push(data.toString('base64'));
    states.push(current);
  }
  const trajectory = Buffer.alloc(2*N*states.length);
  states.flat().forEach((v,i) => trajectory.writeUInt16LE(v,2*i));
  const input = JSON.stringify({ start: states[0], blocks });
  return { input, expected: candidateDigest('fixture{' + sha(trajectory) + '}'),
    manifest: { source:'synthetic', id:'buoy-archive-' + group, prompt:relayPrompt, origin:'local',
      index:group, category:'practice', asset:'buoys.json', sha256:sha(input) } };
}
