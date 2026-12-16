import { copyFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { openLab } from '../src/offline/lab.js';
export { until } from '../src/offline/lab.js';

export async function lab(t: TestContext) {
  const instance = await openLab();
  t.after(instance.close);
  return instance;
}

export async function probeConfig(home: string, mode: string) {
  await copyFile(join(import.meta.dirname, 'probe.js'), join(home, 'probe.mjs'));
  return `
[modes."${mode}".tools]
permission_mode = "default"
workspace_tools = false
process_manager = false
builtin_agent_tools = false
allowed_tools = ["note_stamp"]
[modes."${mode}".plugins.lab]
enabled = true
entry = "./probe.mjs"
allowed_tools = ["note_stamp"]
auto_approve_tools = ["note_stamp"]
`;
}
