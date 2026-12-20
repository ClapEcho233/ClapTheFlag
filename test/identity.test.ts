import assert from 'node:assert/strict';
import test from 'node:test';
import { identify, requireSameVersion, PI_VERSION } from '../src/identity.js';

test('T19 installed Pi, project, policy and tool inventory are frozen', async () => {
  const before = await identify(['ctf_submit']);
  assert.equal(before.host, 'pi-agent-core@' + PI_VERSION);
  assert.equal(before.sdk, 'pi-ai@' + PI_VERSION);
  requireSameVersion(before, await identify(['ctf_submit']));
  const changed = await identify(['ctf_submit', 'ctf_material']);
  assert.throws(() => requireSameVersion(before, changed), /digest/);
  for (const field of Object.keys(before)) {
    assert.throws(() => requireSameVersion(before, { ...before, [field]: 'other' }), new RegExp(field));
  }
});
