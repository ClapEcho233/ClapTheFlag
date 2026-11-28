export interface StallDetectorConfig {
  /** Consecutive turns without new observed/verified ledger progress before checking repetition (default: 6) */
  noProgressTurns: number;
  /** Minimum fraction of repeated signatures or error turns in the no-progress window (default: 0.45) */
  repetitionOrErrorRatio: number;
  /** Number of new `contested` alerts on current branch that indicate a hallucination loop (default: 2) */
  contestedThreshold: number;
  /** Number of `semantic_loop` guardrail blocks on current branch before escalating (default: 2) */
  semanticLoopThreshold: number;
  /** Max share of total job USD budget consumed on one branch without breakthrough (default: 0.35) */
  branchBudgetRatio: number;
  /** Minimum turns on branch before budget-ratio stall fires (default: 3) */
  minTurnsForBudgetStall: number;
  /** Max share of total wall-clock budget spent with zero new observed/verified progress (default: 0.22) */
  noProgressTimeRatio: number;
  /** Minimum turns without progress before noProgressTimeRatio fires (default: 3) */
  minTurnsForTimeStall: number;
  /** Max share of total wall-clock budget a single branch may consume without solving (default: 0.42) */
  branchTimeRatio: number;
  /** Minimum turns on branch 0 before branchTimeRatio fires (default: 10) */
  minTurnsForBranchTimeStall: number;
  /** Scale applied to branchTimeRatio & minTurnsForBranchTimeStall after L1 escalation (default: 0.6) */
  postEscalationTimeScale: number;
  /** Optional hard Branch #0 time share cap regardless of turn count (min 3 turns) to prevent slow-thinking turns from delaying Frontier upgrade (default: 0 = disabled) */
  hardBranch0TimeRatio?: number;
}

export const DEFAULT_STALL_CONFIG: StallDetectorConfig = {
  noProgressTurns: 6,
  repetitionOrErrorRatio: 0.45,
  contestedThreshold: 2,
  semanticLoopThreshold: 2,
  branchBudgetRatio: 0.35,
  minTurnsForBudgetStall: 3,
  noProgressTimeRatio: 0.22,
  minTurnsForTimeStall: 3,
  branchTimeRatio: 0.42,
  minTurnsForBranchTimeStall: 10,
  postEscalationTimeScale: 0.6,
};

export interface StallEvaluationInput {
  turnIndex: number;
  toolSignatures: string[];
  hadError: boolean;
  /** Objective per-turn progress signal (write/edit/aci/upgrade/new non-error command) independent of async memory curation */
  hadConcreteProgress?: boolean;
  totalCostUsd: number;
  maxJobCostUsd: number;
  observedVerifiedCount: number;
  contestedCount: number;
  semanticLoopBlocks: number;
  /** Total elapsed wall-clock seconds since solving started (post-recon) */
  elapsedSec?: number;
  /** Total job wall-clock budget in seconds (optional for time-aware escalation) */
  maxDurationSec?: number;
}

export interface StallEvaluationResult {
  stalled: boolean;
  trigger?:
    | "no_progress_repetition"
    | "contested_hallucination_loop"
    | "branch_budget_share"
    | "no_progress_time"
    | "branch_time_share";
  reason?: string;
}

/**
 * Evaluates whether a solver worker is stuck on an unproductive branch (DESIGN.md §6.3).
 */
export class StallDetector {
  private readonly cfg: StallDetectorConfig;
  private branchIndex = 0;
  private lastProgressTurn = 0;
  private lastProgressElapsedSec = 0;
  private lastObservedCount = 0;
  private branchStartTurn = 0;
  private branchStartElapsedSec = 0;
  private branchBaseCostUsd = 0;
  private branchBaseContested = 0;
  private branchBaseSemanticLoops = 0;
  private branchTimeRatioOverride?: number;
  private branchMinTurnsOverride?: number;
  private readonly windowEntries: Array<{ sigs: string[]; hadError: boolean }> = [];

  constructor(config?: Partial<StallDetectorConfig>, initialObservedCount = 0) {
    this.cfg = { ...DEFAULT_STALL_CONFIG, ...config };
    this.lastObservedCount = initialObservedCount;
  }

  resetBranchBaseline(params: {
    turnIndex: number;
    observedVerifiedCount: number;
    contestedCount: number;
    semanticLoopBlocks: number;
    totalCostUsd: number;
    elapsedSec?: number;
    branchTimeRatioOverride?: number;
    minTurnsOverride?: number;
  }): void {
    this.branchIndex += 1;
    this.branchStartTurn = params.turnIndex;
    this.lastProgressTurn = params.turnIndex;
    this.lastObservedCount = params.observedVerifiedCount;
    this.branchBaseCostUsd = params.totalCostUsd;
    this.branchBaseContested = params.contestedCount;
    this.branchBaseSemanticLoops = params.semanticLoopBlocks;
    this.branchTimeRatioOverride = params.branchTimeRatioOverride;
    this.branchMinTurnsOverride = params.minTurnsOverride;
    if (params.elapsedSec !== undefined) {
      this.branchStartElapsedSec = params.elapsedSec;
      this.lastProgressElapsedSec = params.elapsedSec;
    }
    this.windowEntries.length = 0;
  }

  private checkBranchTimeShare(
    branchTurns: number,
    elapsedSec?: number,
    maxDurationSec?: number,
  ): StallEvaluationResult | undefined {
    if (
      maxDurationSec === undefined ||
      maxDurationSec <= 0 ||
      elapsedSec === undefined ||
      this.cfg.branchTimeRatio <= 0
    ) {
      return undefined;
    }
    const scale = this.branchIndex === 0 ? 1 : this.cfg.postEscalationTimeScale;
    const effectiveRatio = this.branchTimeRatioOverride ?? this.cfg.branchTimeRatio * scale;
    const effectiveMinTurns =
      this.branchMinTurnsOverride ??
      (this.branchIndex === 0
        ? this.cfg.minTurnsForBranchTimeStall
        : Math.max(4, Math.floor(this.cfg.minTurnsForBranchTimeStall * scale)));
    const branchElapsed = Math.max(0, elapsedSec - this.branchStartElapsedSec);

    const hardBranch0Ratio = this.cfg.hardBranch0TimeRatio ?? 0;
    const hitHardBranch0Cap =
      this.branchIndex === 0 &&
      hardBranch0Ratio > 0 &&
      ((branchTurns >= 3 && branchElapsed >= maxDurationSec * hardBranch0Ratio) ||
        (branchTurns >= 2 && branchElapsed >= maxDurationSec * Math.max(hardBranch0Ratio, 0.42)));

    if ((branchTurns >= effectiveMinTurns && branchElapsed >= maxDurationSec * effectiveRatio) || hitHardBranch0Cap) {
      const capPct = ((hitHardBranch0Cap ? hardBranch0Ratio : effectiveRatio) * 100).toFixed(0);
      return {
        stalled: true,
        trigger: "branch_time_share",
        reason: `Branch #${this.branchIndex} spent ${branchElapsed.toFixed(0)}s (>= ${capPct}% of ${maxDurationSec}s budget) across ${branchTurns} turns without solving`,
      };
    }
    return undefined;
  }

  evaluateTurn(input: StallEvaluationInput): StallEvaluationResult {
    const branchTurns = input.turnIndex - this.branchStartTurn;

    // Never disrupt the solver during the final 15% of solve wall-clock budget so it can finish & submit
    if (
      input.maxDurationSec !== undefined &&
      input.maxDurationSec > 0 &&
      input.elapsedSec !== undefined &&
      (input.maxDurationSec - input.elapsedSec) / input.maxDurationSec <= 0.15
    ) {
      return { stalled: false };
    }

    // Always check hard hallucination / semantic dead-loop triggers BEFORE the hadConcreteProgress
    // early return so an edit->same-error spin loop cannot mask repeated contested/loop blocks!
    const newContestedEarly = input.contestedCount - this.branchBaseContested;
    if (newContestedEarly >= this.cfg.contestedThreshold) {
      return {
        stalled: true,
        trigger: "contested_hallucination_loop",
        reason: `${newContestedEarly} contested Memory Agent hallucination alerts on this branch`,
      };
    }

    const newSemanticLoopsEarly = input.semanticLoopBlocks - this.branchBaseSemanticLoops;
    if (newSemanticLoopsEarly >= this.cfg.semanticLoopThreshold) {
      return {
        stalled: true,
        trigger: "contested_hallucination_loop",
        reason: `${newSemanticLoopsEarly} semantic dead-loop blocks on this branch without pivoting`,
      };
    }

    // Any new observed/verified fact OR objective concrete tool progress resets the short-term
    // no-progress clock (preventing false stalls caused solely by async Memory Agent latency),
    // while still enforcing the per-branch wall-clock share ceiling.
    if (input.observedVerifiedCount > this.lastObservedCount || input.hadConcreteProgress) {
      if (input.observedVerifiedCount > this.lastObservedCount) {
        this.lastObservedCount = input.observedVerifiedCount;
      }
      this.lastProgressTurn = input.turnIndex;
      if (input.elapsedSec !== undefined) {
        this.lastProgressElapsedSec = input.elapsedSec;
      }
      this.windowEntries.length = 0;
      const branchTimeHit = this.checkBranchTimeShare(
        branchTurns,
        input.elapsedSec,
        input.maxDurationSec,
      );
      return branchTimeHit ?? { stalled: false };
    }

    this.windowEntries.push({
      sigs: input.toolSignatures,
      hadError: input.hadError,
    });
    const maxWin = Math.max(this.cfg.noProgressTurns, 4);
    while (this.windowEntries.length > maxWin) {
      this.windowEntries.shift();
    }

    const turnsSinceProgress = input.turnIndex - this.lastProgressTurn;

    // 1. Contested hallucination loop or repeated semantic loop blocks without progress
    const newContested = input.contestedCount - this.branchBaseContested;
    if (newContested >= this.cfg.contestedThreshold) {
      return {
        stalled: true,
        trigger: "contested_hallucination_loop",
        reason: `${newContested} contested Memory Agent hallucination alerts on this branch with no verified progress`,
      };
    }

    const newSemanticLoops = input.semanticLoopBlocks - this.branchBaseSemanticLoops;
    if (newSemanticLoops >= this.cfg.semanticLoopThreshold) {
      return {
        stalled: true,
        trigger: "contested_hallucination_loop",
        reason: `${newSemanticLoops} semantic dead-loop blocks on this branch without pivoting`,
      };
    }

    // 2. Single branch consumed > 35% of total USD budget without new observed progress
    const branchCost = Math.max(0, input.totalCostUsd - this.branchBaseCostUsd);
    if (
      input.maxJobCostUsd > 0 &&
      branchTurns >= this.cfg.minTurnsForBudgetStall &&
      turnsSinceProgress >= this.cfg.minTurnsForBudgetStall &&
      branchCost >= input.maxJobCostUsd * this.cfg.branchBudgetRatio
    ) {
      return {
        stalled: true,
        trigger: "branch_budget_share",
        reason: `Branch spent $${branchCost.toFixed(3)} (>= ${(this.cfg.branchBudgetRatio * 100).toFixed(0)}% of $${input.maxJobCostUsd} budget) without new verified facts`,
      };
    }

    // 3. Wall-clock time spent without any new observed/verified progress
    if (
      input.maxDurationSec !== undefined &&
      input.maxDurationSec > 0 &&
      input.elapsedSec !== undefined &&
      this.cfg.noProgressTimeRatio > 0
    ) {
      const elapsedSinceProgress = Math.max(0, input.elapsedSec - this.lastProgressElapsedSec);
      if (
        turnsSinceProgress >= this.cfg.minTurnsForTimeStall &&
        elapsedSinceProgress >= input.maxDurationSec * this.cfg.noProgressTimeRatio
      ) {
        return {
          stalled: true,
          trigger: "no_progress_time",
          reason: `${elapsedSinceProgress.toFixed(0)}s (>= ${(this.cfg.noProgressTimeRatio * 100).toFixed(0)}% of ${input.maxDurationSec}s budget) across ${turnsSinceProgress} turns without new observed/verified progress`,
        };
      }
    }

    // 4. Single branch consumed too large a share of wall-clock budget without solving
    const branchTimeHit = this.checkBranchTimeShare(
      branchTurns,
      input.elapsedSec,
      input.maxDurationSec,
    );
    if (branchTimeHit) {
      return branchTimeHit;
    }

    // 5. N consecutive turns with zero observed/verified progress + high command repetition or errors
    if (turnsSinceProgress >= this.cfg.noProgressTurns && this.windowEntries.length > 0) {
      const allSigs = this.windowEntries.flatMap((w) => w.sigs);
      const uniqueSigs = new Set(allSigs);
      const repetitionRatio =
        allSigs.length > 1 ? 1 - uniqueSigs.size / allSigs.length : 0;
      const errorRatio =
        this.windowEntries.filter((w) => w.hadError).length / this.windowEntries.length;

      if (
        repetitionRatio >= this.cfg.repetitionOrErrorRatio ||
        errorRatio >= this.cfg.repetitionOrErrorRatio ||
        allSigs.length === 0
      ) {
        return {
          stalled: true,
          trigger: "no_progress_repetition",
          reason: `${turnsSinceProgress} turns without new observed/verified ledger progress (repetition=${(repetitionRatio * 100).toFixed(0)}%, errorRate=${(errorRatio * 100).toFixed(0)}%)`,
        };
      }
    }

    return { stalled: false };
  }
}
