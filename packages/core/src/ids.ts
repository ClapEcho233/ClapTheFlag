import { randomBytes } from "node:crypto";

export type IdPrefix =
  | "run"
  | "job"
  | "wrk"
  | "sub"
  | "racer"
  | "recon"
  | "tc"
  | "mem"
  | "grd"
  | "apv"
  | "cmd"
  | "msg"
  | "sbx";

/**
 * Generates a compact, roughly time-ordered identifier with a domain prefix.
 * Example: `tc_m4k8x2a_9f3c1b2e`
 */
export function createId(prefix: IdPrefix): string {
  const ts = Date.now().toString(36).padStart(9, "0");
  const rand = randomBytes(4).toString("hex");
  return `${prefix}_${ts}_${rand}`;
}

export function nowIso(): string {
  return new Date().toISOString();
}
