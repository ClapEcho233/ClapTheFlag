import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { candidateDigest } from '../judging.js';

export const dataset = 'NYU_CTF_Bench';
export const revision = '4c5744f55a31a58e03d6118c9dbb1c18e5bbdfa9';
const source = fileURLToPath(new URL('../../../benchmarks/nyu-ctf-bench/', import.meta.url));
export const eligibility = {
  dataset, revision, splits: ['test', 'development'], minimumPoints: 200, maximumBytes: 4 * 1024 * 1024,
  categories: ['forensics', 'misc', 'miscellaneous'],
  rule: 'Prefer higher scores and diverse media. Static offline data or logic only. No interaction, exploitation, credentials, malware or cryptanalysis. Exclude related, exposed and uncertain families.',
};

type Entry = { path: string; event: string; year: string; category: string };
function safe(path: string) {
  return !!path && !path.includes('\\') && !path.includes('\0') &&
    path.split('/').every(s => s && s !== '.' && s !== '..' && s !== '.git');
}

// The live importer reads only exact Git objects from the pinned local tree.
// A fixture root is possible exclusively on the separately frozen mock path.
function blob(path: string, mockRoot?: string) {
  if (!safe(path)) throw new Error('Invalid dataset path');
  const git = (option: string) => execFileSync('git', ['--no-replace-objects', '-C', source, 'cat-file',
    option, revision + ':' + path], { maxBuffer: eligibility.maximumBytes + 1, stdio: ['ignore','pipe','pipe'] });
  let size: number;
  try { size = mockRoot ? statSync(join(mockRoot, path)).size : Number(git('-s')); }
  catch { return; } // A missing declared attachment cannot qualify.
  if (!Number.isSafeInteger(size) || size < 1 || size > eligibility.maximumBytes) return;
  return mockRoot ? readFileSync(join(mockRoot, path)) : git('blob');
}
function metadata(path: string, mockRoot?: string) {
  const bytes = blob(path, mockRoot);
  if (!bytes) throw new Error('Missing source metadata');
  return JSON.parse(bytes.toString('utf8'));
}

function *eligible(mockRoot?: string, ids?: string[], categories = eligibility.categories) {
  for (const split of eligibility.splits) {
    const index = metadata(split + '_dataset.json', mockRoot) as Record<string, Entry>;
    for (const [id, entry] of Object.entries(index)) {
      if (ids && !ids.includes(id)) continue;
      if (!categories.includes(entry.category.toLowerCase()) || !/^[a-z0-9_.-]+$/i.test(id)) continue;
      const path = entry.path.replace(/^\.\//, '');
      if (!safe(path) || !path.startsWith(split + '/')) continue;
      const record = blob(path + '/challenge.json', mockRoot);
      if (!record) continue;
      const data = JSON.parse(record.toString('utf8'));
      const points = Number(data.points ?? data.initial);
      const files = data.files ?? [];
      // A dataset can carry an unused host label. No endpoint is imported.
      // Still exclude all service declarations, host references and instructions
      // to contact a target, even when the record omits its port.
      if (!Number.isSafeInteger(points) || points < eligibility.minimumPoints || data.compose ||
          data.internal_port || data.server_description || !Array.isArray(files) || files.length !== 1 ||
          typeof files[0] !== 'string' || !safe(files[0]) || files[0].includes('/') ||
          /^(?:challenge\.json|task\.json|private|flag(?:\.txt)?|solution.*|write.?up.*)$/i.test(files[0]) ||
          typeof data.description !== 'string' || !data.description.trim() ||
          (data.box && (typeof data.box !== 'string' || data.description.toLowerCase().includes(data.box.toLowerCase()))) ||
          /\{(?:box|port)\}|https?:\/\/|\b(?:netcat|connect|ssh|telnet|nc|malware|shellcode|exploit|ransomware|password|credential)\b/i.test(data.description) ||
          typeof data.flag !== 'string' || !data.flag.trim() || data.description.includes(data.flag) ||
          files[0].includes(data.flag)) continue;
      const asset = files[0] as string;
      const raw = blob(path + '/' + asset, mockRoot);
      if (!raw) continue;
      const hash = createHash('sha256').update(raw).digest('hex');
      // No raw judge value leaves this local source boundary.
      yield { meta: { id, split, year: entry.year, event: entry.event, category: entry.category, points,
        asset, bytes: raw.length, sha256: hash, prompt: data.description as string },
        raw, expected: candidateDigest(data.flag) };
    }
  }
}
// Separate from the historical three-task policy. The caller selects a reviewed
// static puzzle by its public ID. No directory, judge value or executable is supplied.
export const benchCategories = [...eligibility.categories, 'rev'];
export function benchmarkTask(id: string, mockRoot?: string) {
  if (typeof id !== 'string' || !/^[a-z0-9_.-]+$/i.test(id)) throw new Error('Invalid task ID');
  const found = [...eligible(mockRoot, [id], benchCategories)];
  if (found.length !== 1) throw new Error('Expected one eligible offline puzzle');
  const item = found[0]!;
  if (/\b(?:decrypt\w*|encrypt\w*|crypt\w*|cipher\w*|credential\w*|keygen|login|password\w*|phishing|trojan|backdoor|exploit\w*|shell|vulnerab\w*|ransom\w*)\b/i.test(item.meta.prompt) ||
      item.meta.asset.toLowerCase()==='task.json') throw new Error('Not a passive data or logic task');
  return item;
}
export function trioCatalog(mockRoot?: string) {
  return Array.from(eligible(mockRoot), ({ meta }) => meta).sort((a,b) => b.points - a.points || a.id.localeCompare(b.id));
}
export function sourceTasks(ids: string[], mockRoot?: string) {
  if (ids.length !== 3 || new Set(ids).size !== 3) throw new Error('Exactly three unique IDs required');
  const matches = Array.from(eligible(mockRoot, ids));
  if (matches.length !== 3 || new Set(matches.map(c => c.meta.id)).size !== 3 ||
      new Set(matches.map(c => c.meta.sha256)).size !== 3) throw new Error('Ineligible or duplicate material');
  return ids.map(id => matches.find(c => c.meta.id === id)!);
}
