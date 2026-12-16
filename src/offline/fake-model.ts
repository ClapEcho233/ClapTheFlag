import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer, type ServerResponse } from 'node:http';
import { text } from 'node:stream/consumers';

// A function answer computes its reply from the latest tool output in the current request, for
// arguments only known at run time such as trace IDs and byte ranges. Nothing is retained.
export type AnswerContext = { lastToolOutput: string | null };
export type Answer =
  | { tool: string; args?: Record<string, unknown> } | { text: string } | 'hold' | 'retry'
  | ((context: AnswerContext) => Answer);
interface Request {
  model: string;
  input: unknown;
  instructions?: string;
  tools?: { name: string }[];
}

// Saturn serializes a tool outcome as JSON; return its text parts, or the raw output otherwise.
function outputText(output: unknown): string {
  let value = output;
  if (typeof output === 'string') {
    try { value = JSON.parse(output); } catch { return output; }
  }
  const content = (value as { content?: unknown } | null)?.content;
  if (Array.isArray(content)) return content.map(part => typeof part?.text === 'string' ? part.text : '').join('');
  return typeof output === 'string' ? output : JSON.stringify(output ?? null);
}

function lastToolOutput(input: unknown): string | null {
  if (!Array.isArray(input)) return null;
  for (let i = input.length - 1; i >= 0; i--) {
    const item: unknown = input[i];
    if (typeof item !== 'object' || item === null || (item as { type?: unknown }).type !== 'function_call_output') continue;
    return outputText((item as { output?: unknown }).output);
  }
  return null;
}

export async function fakeModel() {
  const answers: Answer[] = [];
  let admitted: Promise<void> = Promise.resolve();
  const requests: {
    id: string;
    model: string;
    tools: string[];
    review: boolean;
    sawMarker: boolean;
    sawBrief: boolean;
    sawRevocation: boolean;
    usage?: { input_tokens: number; output_tokens: number };
    state: 'pending' | 'closed' | 'answered' | 'retry';
  }[] = [];
  const server = createServer(async (req, res: ServerResponse) => {
    if (req.method !== 'POST' || req.url !== '/v1/responses') {
      res.writeHead(404).end();
      return;
    }
    const body: Request = JSON.parse(await text(req));
    // Retain only observations about synthetic input. Never store messages or headers.
    const input = JSON.stringify(body.input);
    const id = requests.length + 1;
    const row: (typeof requests)[number] = {
      id: randomUUID(), model: body.model, tools: body.tools?.map(t => t.name) ?? [],
      review: (body.instructions ?? input).includes('strict completion verifier'),
      sawMarker: input.includes('synthetic-main-marker'),
      // Non-sensitive flags: whether the request carried a ClapTheFlag brief or a revocation line.
      // Seeing either proves submission reached this request, not that a model read it.
      sawBrief: input.includes('ClapTheFlag 证据简报'),
      sawRevocation: input.includes('! 撤销 条目'),
      state: 'pending',
    };
    requests.push(row);
    await admitted;
    if (res.destroyed) return;
    let answer = answers.shift();
    try {
      while (typeof answer === 'function') answer = answer({ lastToolOutput: lastToolOutput(body.input) });
    } catch {
      answer = undefined; // a broken script answers 400 like an exhausted queue
    }
    if (answer === 'hold') {
      res.on('close', () => { row.state = 'closed'; });
      return;
    }
    if (!answer || answer === 'retry') {
      if (answer) row.state = 'retry';
      res.writeHead(answer ? 503 : 400).end();
      return;
    }
    const item = 'tool' in answer
      ? { type: 'function_call', id: 'fc_' + id, call_id: 'call_' + id,
          name: answer.tool, arguments: JSON.stringify(answer.args ?? {}), status: 'completed' }
      : { type: 'message', id: 'msg_' + id, role: 'assistant', status: 'completed',
          content: [{ type: 'output_text', text: answer.text, annotations: [] }] };
    row.state = 'answered';
    row.usage = { input_tokens: 20, output_tokens: 10 };
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
      id: 'resp_' + id, object: 'response', model: body.model, created_at: 1,
      status: 'completed', output: [item], usage: { ...row.usage, total_tokens: 30 },
    }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Missing loopback port');
  return {
    url: 'http://127.0.0.1:' + address.port + '/v1', requests, answers,
    holdUntil(signal: Promise<void>) { admitted = signal; },
    async close() {
      server.close();
      server.closeAllConnections();
      await once(server, 'close');
    },
  };
}
