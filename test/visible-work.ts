// Pure fake supplier policy. The only input is the body Pi is about to send.
// No access to the harness, its phase, file system, previous responses or answer.
type Call = { name: string; args: Record<string, unknown> };
type Message = { role: string; content: string; tool_calls?: { function: { name: string } }[] };
type File = { path: string; version: string; incomplete: boolean };

export function visibleAction(wire: string): Call {
  const { messages, tools } = JSON.parse(wire) as { messages: Message[]; tools: { function: { name: string } }[] };
  const call = (name: string, args: Call['args'] = {}): Call => {
    if (!tools.some(t => t.function.name === name)) throw new Error('Unavailable visible tool');
    return { name, args };
  };
  const tool = messages.findLast(m => m.role === 'tool');
  if (!tool) {
    const brief = messages.findLast(m => m.role === 'user')?.content ?? '';
    const action = /历史尝试 \S+ ([a-f0-9]{64}) /.exec(brief)?.[1];
    return action ? call('ask_memory', { id: action }) : call('list_files');
  }
  const result = JSON.parse(tool.content);
  const prior = messages.findLast(m => m.role === 'assistant')?.tool_calls?.[0]?.function.name;
  if (prior === 'ask_memory') return call('list_files');
  if (result.exit !== 0) throw new Error('Previous action failed');
  if (prior === 'list_files') {
    const files: File[] = JSON.parse(result.result).files;
    const usable = files.filter(f => !f.incomplete);
    const source = usable.find(f => f.path.endsWith('.json')) ?? usable.find(f => f.path.endsWith('.py'));
    if (!source) throw new Error('No usable work on the visible listing');
    return call('read_file', { path: source.path, version: source.version });
  }
  if (prior === 'read_file') {
    const file = JSON.parse(result.result);
    if (file.partial || file.incomplete) throw new Error('Incomplete file');
    if (file.path.endsWith('.py')) {
      const path = /open\("([^"]+)", *"w"\)/.exec(file.text)?.[1];
      if (!path) throw new Error('No visible output path');
      return call('run_command', { command: 'python3', script: file.path, version: file.version, writes: [{ path }] });
    }
    if (file.path.endsWith('.json') && JSON.parse(file.text).every(Number.isSafeInteger)) {
      return call('run_command', { command: 'python3',
        code: 'import json\nprint(sum(json.load(open(' + JSON.stringify(file.path) + '))))\nprint(chr(1)*64000)' });
    }
  }
  if (prior === 'run_command') {
    const first = (result.head?.text ?? result.result).split('\n')[0];
    if (/^\d+$/.test(first)) {
      const format = messages.find(m => m.role === 'user')?.content.match(/([a-z]+)\{N\}/)?.[1];
      if (!format) throw new Error('Missing public submission format');
      return call('ctf_submit', { candidate: format + '{' + first + '}' });
    }
    return call('list_files');
  }
  throw new Error('Insufficient visible progress');
}
