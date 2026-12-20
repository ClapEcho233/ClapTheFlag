import { randomUUID } from 'node:crypto';
import { closeSync, constants, lstatSync, mkdirSync, openSync, realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isDeepStrictEqual } from 'node:util';
import { readPlainObject, readText } from '../material.js';
import { digest } from '../runtime/policy.js';
import { EvidenceStore } from '../evidence/store.js';

type Freeze = { id: string; at: number };
type Selection = { source: string; taskId: string; taskHash: string; family: string };

// The caller supplies only the public, task-independent policy. Reject values
// that could disappear or change when serialized for later comparison.
function encode(spec: object) {
  const json = JSON.stringify(spec);
  if (!spec || typeof spec !== 'object' || Array.isArray(spec) || !json || !isDeepStrictEqual(spec, JSON.parse(json))) {
    throw new Error('Invalid policy');
  }
  return json;
}

function openStore(root: string, mode: 'freeze' | 'verify' | 'bind') {
  const base = resolve(root);
  if (mode === 'freeze') mkdirSync(base, { recursive: true, mode: 0o700 });
  if (!lstatSync(base).isDirectory()) throw new Error('Unsafe policy root');
  const directory = join(realpathSync(base), 'provider-policies');
  if (mode === 'freeze') mkdirSync(directory, { recursive: true, mode: 0o700 });
  const dir = lstatSync(directory);
  if (!dir.isDirectory() || dir.uid !== process.getuid?.() || (dir.mode & 0o777) !== 0o700) {
    throw new Error('Unsafe policy directory');
  }
  const path = join(directory, 'records.sqlite');
  if (mode === 'freeze') {
    try { closeSync(openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; }
  }
  for (const suffix of ['', '-journal', '-wal', '-shm']) {
    const file = lstatSync(path + suffix, { throwIfNoEntry: false });
    if (!file && suffix) continue;
    if (!file?.isFile() || file.nlink !== 1 || file.uid !== dir.uid || (file.mode & 0o077)) {
      throw new Error('Unsafe policy file');
    }
  }
  return new DatabaseSync(path, { readOnly: mode === 'verify', timeout: 5000 });
}

// The database records local ordering only. The clock and files belong to
// the operator. Each freeze is distinct even for two equal policy snapshots.
export function freezePolicy(root: string, spec: object): Freeze {
  const json = encode(spec);
  using db = openStore(root, 'freeze');
  db.exec(`BEGIN IMMEDIATE;
    CREATE TABLE IF NOT EXISTS policies(
      id TEXT PRIMARY KEY, at INTEGER NOT NULL, nonce TEXT NOT NULL, spec TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS selections(
      policy TEXT PRIMARY KEY REFERENCES policies(id), at INTEGER NOT NULL, selection TEXT NOT NULL);`);
  const at = Date.now(), nonce = randomUUID();
  const id = digest({ at, nonce, spec: json });
  db.prepare('INSERT INTO policies VALUES(?,?,?,?)').run(id, at, nonce, json);
  db.exec('COMMIT');
  return { id, at };
}

function check(db: DatabaseSync, id: string, spec: object): Freeze {
  if (typeof id !== 'string' || !/^[a-f0-9]{64}$/.test(id)) throw new Error('Invalid policy ID');
  const row = db.prepare('SELECT at, nonce, spec FROM policies WHERE id=?').get(id);
  if (!row || typeof row.at !== 'number' || !Number.isSafeInteger(row.at) || typeof row.nonce !== 'string' ||
      row.spec !== encode(spec) || digest({ at: row.at, nonce: row.nonce, spec: row.spec }) !== id) {
    throw new Error('Missing or changed policy');
  }
  return { id, at: row.at };
}

export function verifyPolicy(root: string, id: string, spec: object): Freeze {
  using db = openStore(root, 'verify');
  return check(db, id, spec);
}

// A benchmark roster is selected only after the task-independent policy is sealed.
export function readPolicy(root: string, id: string) {
  using db = openStore(root, 'verify');
  const row = db.prepare('SELECT spec FROM policies WHERE id=?').get(id);
  if (!row) throw new Error('Missing frozen policy');
  const spec: Record<string, unknown> = JSON.parse(String(row.spec));
  check(db, id, spec);
  return spec;
}

// A regression may pin an existing selection without reopening the old trial or its evidence.
export function priorSelection(root: string, id: string) {
  using db = openStore(root, 'verify');
  const row = db.prepare('SELECT spec,selection FROM policies JOIN selections ON id=policy WHERE id=?').get(id);
  if (!row) throw new Error('Missing prior selection');
  const spec: Record<string,unknown> = JSON.parse(String(row.spec));
  check(db, id, spec);
  return { spec, selection: JSON.parse(String(row.selection)) as Selection };
}

// Only databases registered by this execution path may be reopened for
// delayed expiry. Never scan the workspace or sweep legacy practice data.
export function maintainRetention(root: string, record?: { approval: string; trialId: string; due: number }) {
  using db = openStore(root, 'bind');
  db.exec('CREATE TABLE IF NOT EXISTS retention(approval TEXT PRIMARY KEY, trial TEXT NOT NULL, due INTEGER NOT NULL, file TEXT NOT NULL)');
  function locate(approval: string) {
    if (!/^[a-f0-9]{64}$/.test(approval)) throw new Error('Invalid approval');
    const dir = join(realpathSync(root), 'check-' + approval);
    const path = join(dir, 'evidence.sqlite');
    const d = lstatSync(dir), f = lstatSync(path, { bigint: true });
    if (!d.isDirectory() || d.uid !== process.getuid?.() || (d.mode & 0o077) ||
        !f.isFile() || f.nlink !== 1n || Number(f.uid) !== d.uid) throw new Error('Unsafe evidence store');
    return { path, file: [f.dev, f.ino, f.birthtimeNs].join('/') };
  }
  if (record) db.prepare('INSERT INTO retention VALUES(?,?,?,?)').run(
    record.approval, record.trialId, record.due, locate(record.approval).file);
  for (const row of db.prepare('SELECT * FROM retention WHERE due<=?').all(Date.now())) {
    const { path, file } = locate(String(row.approval));
    if (file !== row.file) throw new Error('Evidence identity changed');
    const evidence = new EvidenceStore(path);
    try { evidence.purgeExpired(String(row.trial)); } finally { evidence.close(); }
    db.prepare('DELETE FROM retention WHERE approval=? AND file=?').run(row.approval!, file);
  }
}

export function bindSelection(root: string, id: string, spec: object, selection: Selection): void {
  const fields = readPlainObject(selection, ['source', 'taskId', 'taskHash', 'family']);
  const json = JSON.stringify(Object.fromEntries([...fields].map(([key, value]) => [key, readText(value)])));
  using db = openStore(root, 'bind');
  // Compare and claim in one transaction. Closing on error rolls back any
  // unfinished transaction, including when the process stops before COMMIT.
  db.exec('BEGIN IMMEDIATE');
  const frozen = check(db, id, spec);
  const prior = db.prepare('SELECT selection FROM selections WHERE policy=?').get(id);
  if (prior) {
    if (prior.selection !== json) throw new Error('Policy already bound to another selection');
  } else {
    const at = Date.now();
    if (at < frozen.at) throw new Error('Selection predates policy');
    db.prepare('INSERT INTO selections VALUES(?,?,?)').run(id, at, json);
  }
  db.exec('COMMIT');
}
