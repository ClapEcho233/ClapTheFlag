export const PACKAGE_NAME = "@claptheflag/core" as const;

export type ChallengeCategory =
  | "web"
  | "pwn"
  | "rev"
  | "crypto"
  | "misc"
  | "forensics"
  | "unknown";

export type SolveStrategyMode = "progressive" | "racing";

export type SandboxImageProfile =
  | "ctf-base"
  | "ctf-web"
  | "ctf-rev-pwn"
  | "ctf-crypto";

export type EpistemicStatus =
  | "observed"
  | "verified"
  | "inferred"
  | "contested"
  | "superseded";

export type InjectionRisk = "none" | "suspected" | "confirmed";
