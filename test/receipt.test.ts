import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { signReceipt, verifyReceipt, type Receipt, type SignedReceipt } from '../src/receipt.js';

const keys = generateKeyPairSync('ed25519'), other = generateKeyPairSync('ed25519');
const digest = '0123456789abcdef'.repeat(4);
const base: Receipt = {
  id: 'rcpt-1', trialId: 'trial-1', digest, judgeId: 'judge-1', version: '1.0.0',
  verdict: 'accepted', issuedAt: 1_700_000_000_000, simulated: true, kind: 'decision',
};

test('signs and verifies valid receipts across verdicts, kinds, and safe boundaries', () => {
  const cases: Receipt[] = [
    base,
    { ...base, id: 'rcpt-2', verdict: 'rejected', kind: 'review', issuedAt: 0 },
    { ...base, id: 'rcpt-3', verdict: 'indeterminate', issuedAt: Number.MAX_SAFE_INTEGER },
  ];
  for (const receipt of cases) {
    const signed = signReceipt(receipt, keys.privateKey);
    assert.match(signed.signature, /^[A-Za-z0-9+/]{85}[AQgw]==$/);
    const raw: unknown = signed;
    assert.ok(verifyReceipt(raw, keys.publicKey));
    const verified: SignedReceipt = raw;
    assert.deepEqual(verified.receipt, receipt);
  }
});

test('uses fixed field order independent of object key order', () => {
  const reordered: Receipt = {
    kind: base.kind, simulated: base.simulated, issuedAt: base.issuedAt, verdict: base.verdict,
    version: base.version, judgeId: base.judgeId, digest: base.digest, trialId: base.trialId, id: base.id,
  };
  const s1 = signReceipt(base, keys.privateKey);
  assert.equal(s1.signature, signReceipt(reordered, keys.privateKey).signature);
  assert.equal(verifyReceipt({ receipt: reordered, signature: s1.signature }, keys.publicKey), true);
});

test('rejects tampering, wrong public key, and non-canonical base64 signatures', () => {
  const signed = signReceipt(base, keys.privateKey), { signature: sig } = signed;
  const badSig = sig.replace(/./, (c) => (c === 'A' ? 'B' : 'A'));
  const badBits = `${sig.slice(0, 85)}${String.fromCharCode(sig.charCodeAt(85) + 1)}==`;
  assert.equal(verifyReceipt(signed, other.publicKey), false);
  for (const bad of [
    { ...signed, receipt: { ...base, verdict: 'rejected' } }, { ...signed, receipt: { ...base, issuedAt: base.issuedAt + 1 } },
    { ...signed, signature: badSig }, { ...signed, signature: sig.slice(0, -2) }, { ...signed, signature: ` ${sig}` }, { ...signed, signature: badBits },
  ]) assert.equal(verifyReceipt(bad, keys.publicKey), false);
});

test('enforces strict schema and rejects non-simulated receipts', () => {
  const signed = signReceipt(base, keys.privateKey);
  const badReceipts: unknown[] = [
    Object.fromEntries(Object.entries(base).filter(([k]) => k !== 'judgeId')),
    { ...base, extra: 'x' }, { ...base, simulated: false }, { ...base, id: '' }, { ...base, trialId: '' }, { ...base, judgeId: '' },
    { ...base, version: '' }, { ...base, verdict: 'pending' }, { ...base, kind: 'audit' }, { ...base, digest: digest.toUpperCase() },
    { ...base, digest: digest.slice(1) }, { ...base, digest: `${digest}a` }, { ...base, digest: 'g'.repeat(64) },
    { ...base, issuedAt: -1 }, { ...base, issuedAt: 1.5 }, { ...base, issuedAt: Number.MAX_SAFE_INTEGER + 1 }, { ...base, issuedAt: Number.NaN },
  ];
  for (const bad of [
    null, [], { receipt: base }, { signature: signed.signature }, { ...signed, extra: 1 },
    { receipt: base, signature: '' },
  ]) assert.equal(verifyReceipt(bad, keys.publicKey), false);
  for (const receipt of badReceipts) {
    assert.equal(verifyReceipt({ receipt, signature: signed.signature }, keys.publicKey), false);
    assert.throws(() => signReceipt(receipt as Receipt, keys.privateKey));
  }
  assert.throws(() => signReceipt(base, keys.publicKey));
});
