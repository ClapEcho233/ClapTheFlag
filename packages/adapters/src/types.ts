import type { ChallengeCategory, ChallengeSource, ChallengeSpec } from "@claptheflag/core";

export interface ChallengeFilter {
  ids?: string[];
  categories?: ChallengeCategory[];
  difficulty?: string;
  years?: string[];
  events?: string[];
  split?: "test" | "development" | "all";
  limit?: number;
}

export interface PreparedChallenge {
  spec: ChallengeSpec;
  stagingDir: string;
  attachmentsDir?: string;
  expectedFlag?: string;
  expectedFlagSha256?: string;
}

export interface RunningTargetHandle {
  networkName?: string;
  host?: string;
  port?: number;
  url?: string;
  env?: Record<string, string>;
  cleanup(): Promise<void>;
}

export interface FlagVerifyResult {
  accepted: boolean;
  reason: string;
}

export interface ChallengeSourceAdapter {
  readonly sourceName: ChallengeSource;
  listChallenges(filter?: ChallengeFilter): Promise<ChallengeSpec[]>;
  prepareChallenge(challengeId: string, workStagingDir: string): Promise<PreparedChallenge>;
  startTarget?(prepared: PreparedChallenge, jobId: string): Promise<RunningTargetHandle | undefined>;
  stopTarget?(handle: RunningTargetHandle): Promise<void>;
  verifyFlag(prepared: PreparedChallenge, candidateFlag: string): Promise<FlagVerifyResult>;
}
