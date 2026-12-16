import { randomUUID } from 'node:crypto';
import { bundleDigest, identify, requireSameVersion, type Identity } from './identity.js';
import { connect } from 'node:net';
import {
  decodeCommand, decodeReply, encodeIpcFrame, IpcFrameReader, maxReplyBodyBytes,
  privateIpcDirectoryState, resolveHostEndpoint, validHostCommandResult,
  type HostCommandInput, type HostCommandResults,
} from '@saturn-universe/protocol';

// No run.resume entry point. Only the lab submits synthetic input.
type Command = Extract<HostCommandInput, { type:
  'host.status' | 'host.shutdown' | 'workspace.query' | 'workspace.create' | 'session.create' |
  'run.submit' | 'run.query' | 'run.cancel' | 'run.timeline' | 'session.usage' | 'session.btw' | 'surface.compact'
}>;

// One command per connection. Only the local Host owns session and model iteration.
export async function hostCommand<C extends Command>(
  root: string, command: C,
): Promise<HostCommandResults[C['type']]> {
  const { endpoint, privateFallback } = resolveHostEndpoint(root);
  if (privateFallback && await privateIpcDirectoryState(privateFallback.directory) !== 'ready') {
    throw new Error('Saturn IPC directory unavailable');
  }
  const request = decodeCommand(JSON.stringify({
    protocolVersion: 1, requestId: randomUUID(), commandId: randomUUID(), command,
  }));
  const socket = connect({ path: endpoint, signal: AbortSignal.timeout(15_000) });
  const reader = new IpcFrameReader(maxReplyBodyBytes);
  try {
    socket.setEncoding('utf8');
    socket.write(encodeIpcFrame(request));
    for await (const chunk of socket) {
      reader.append(chunk);
      const frame = reader.take();
      if (frame === undefined) continue;
      if (frame === null) throw new Error('Oversized Saturn reply');
      const reply = decodeReply(frame);
      if (reply.requestId !== request.requestId) throw new Error('Mismatched Saturn reply');
      if (!reply.ok) throw new Error(command.type + ' ' + reply.error.code + ' ' + reply.error.message);
      if (!validHostCommandResult(request.command, reply.result)) throw new Error('Invalid Saturn reply');
      return reply.result as HostCommandResults[C['type']];
    }
    throw new Error('Host closed without a reply');
  } finally {
    socket.destroy();
  }
}

// Compatibility is necessary for resumption. It does not authorize a new model call.
export async function inspectMode(root: string, bundle: string, frozen?: Identity) {
  const status = await hostCommand(root, { type: 'host.status' });
  const identity = identify(status, await bundleDigest(bundle));
  if (frozen) requireSameVersion(frozen, identity);
  return { status, identity };
}
