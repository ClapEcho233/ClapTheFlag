import { Buffer } from 'node:buffer';
import { KeyObject, sign, verify } from 'node:crypto';

export type Receipt = {
  id: string;
  trialId: string;
  digest: string;
  judgeId: string;
  version: string;
  verdict: 'accepted' | 'rejected' | 'indeterminate';
  issuedAt: number;
  simulated: true;
  kind: 'decision' | 'review';
};

export type SignedReceipt = { receipt: Receipt; signature: string };

const HEX64 = /^[0-9a-f]{64}$/;
const RECEIPT_KEYS = ['id', 'trialId', 'digest', 'judgeId', 'version', 'verdict', 'issuedAt', 'simulated', 'kind'] as const;
const SIGNED_KEYS = ['receipt', 'signature'] as const;

const isPlainObject = (v: unknown): v is Record<string, unknown> => {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto: unknown = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};
const hasExactKeys = (obj: Record<string, unknown>, keys: readonly string[]): boolean =>
  Reflect.ownKeys(obj).length === keys.length &&
  keys.every((k) => {
    const d = Object.getOwnPropertyDescriptor(obj, k);
    return d !== undefined && d.enumerable === true && 'value' in d;
  });
const isNonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0;
const isEd25519Key = (key: unknown, type: 'private' | 'public'): boolean =>
  key instanceof KeyObject && key.type === type && key.asymmetricKeyType === 'ed25519';

const parseReceipt = (v: unknown): Receipt | null => {
  if (!isPlainObject(v) || !hasExactKeys(v, RECEIPT_KEYS)) return null;
  const id = v['id'], trialId = v['trialId'], digest = v['digest'], judgeId = v['judgeId'], version = v['version'];
  const verdict = v['verdict'], issuedAt = v['issuedAt'], simulated = v['simulated'], kind = v['kind'];
  if (!isNonEmpty(id) || !isNonEmpty(trialId) || !isNonEmpty(judgeId) || !isNonEmpty(version)) return null;
  if (typeof digest !== 'string' || !HEX64.test(digest)) return null;
  if (verdict !== 'accepted' && verdict !== 'rejected' && verdict !== 'indeterminate') return null;
  if (typeof issuedAt !== 'number' || !Number.isSafeInteger(issuedAt) || issuedAt < 0 || Object.is(issuedAt, -0)) return null;
  if (simulated !== true || (kind !== 'decision' && kind !== 'review')) return null;
  return { id, trialId, digest, judgeId, version, verdict, issuedAt, simulated, kind };
};

export function signReceipt(receipt: Receipt, privateKey: KeyObject): SignedReceipt {
  const normalized = parseReceipt(receipt);
  if (!normalized) throw new TypeError('Invalid receipt');
  if (!isEd25519Key(privateKey, 'private')) throw new TypeError('Expected Ed25519 private key');
  const signature = sign(null, Buffer.from(JSON.stringify(normalized), 'utf8'), privateKey).toString('base64');
  return { receipt: normalized, signature };
}

export function verifyReceipt(input: unknown, publicKey: KeyObject): input is SignedReceipt {
  if (!isEd25519Key(publicKey, 'public') || !isPlainObject(input) || !hasExactKeys(input, SIGNED_KEYS)) return false;
  const normalized = parseReceipt(input['receipt']);
  const sig = input['signature'];
  if (!normalized || typeof sig !== 'string' || sig.length !== 88) return false;
  const sigBuf = Buffer.from(sig, 'base64');
  if (sigBuf.length !== 64 || sigBuf.toString('base64') !== sig) return false;
  try {
    return verify(null, Buffer.from(JSON.stringify(normalized), 'utf8'), publicKey, sigBuf);
  } catch {
    return false;
  }
}
