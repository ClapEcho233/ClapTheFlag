import { once } from 'node:events';
import { createServer, type Socket } from 'node:net';
import { submissionSocket } from '../submit-tool.js';
import type { Evaluation } from '../evaluation.js';
import type { Submission } from '../judging.js';

async function readSubmission(socket: Socket) {
  socket.setEncoding('utf8');
  let line = '';
  for await (const chunk of socket.iterator({ destroyOnReturn: false })) {
    line += chunk;
    if (line.includes('\n')) return JSON.parse(line);
  }
  throw new Error('Incomplete submission');
}

export async function listenForSubmissions(root: string, evaluation: Evaluation, trialId: string,
  send: (record: Submission, candidate: string) => void) {
  const active = new Set<Socket>();
  let failure = false;
  const server = createServer(async socket => {
    active.add(socket);
    socket.once('close', () => active.delete(socket));
    socket.setTimeout(5000, () => socket.destroy());
    try {
      const { runId, sessionId, agentSessionId, input } = await readSubmission(socket);
      const result = evaluation.submit(trialId, { runId, sessionId, agentSessionId }, input);
      if (result.status === 'submitted' && result.fresh) send(result.submission, input.candidate);
      socket.end(result.status);
    } catch {
      failure = true;
      socket.destroy();
    }
  });
  server.listen(submissionSocket(root));
  await once(server, 'listening');
  return {
    get failed() { return failure; },
    async close() {
      const closed = once(server, 'close');
      server.close();
      for (const socket of active) socket.destroy();
      await closed;
    },
  };
}
