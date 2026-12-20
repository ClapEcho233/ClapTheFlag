import { Ledger } from '../src/runtime/ledger.js';
import { performWork } from '../src/runtime/work.js';
import { inspectWorkspace, type Workspace } from '../src/runtime/workspace.js';
import { digest } from '../src/runtime/policy.js';

const [db, job, phase] = process.argv.slice(2);
const book = new Ledger(db!, () => 2);
const ws = JSON.parse(book.resources(job!)[0]!.proof!) as Workspace;
const binding = book.state(job!).active;
const args = { path: 'work/restart', text: 'survived' };
const { head } = book.workState(binding, inspectWorkspace(ws));
if (book.beginEffect(binding, 'crash', 'write_file', args, head) !== 'execute') throw new Error('Unexpected replay');
const r = await performWork(book, binding, ws, 'crash', 'write_file', args, new AbortController().signal);
const change = r.change!;
book.endEffect(binding, 'crash', digest(r.output), { ...change, save() {
  change.save();
  if (phase === 'staged') process.kill(process.pid, 'SIGKILL');
} });
process.kill(process.pid, 'SIGKILL');
