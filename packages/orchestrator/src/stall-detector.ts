export interface StallDetectorConfig {
  /** Consecutive turns without new observed/verified ledger progress before checking repetition (default: 8) */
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
}

export const DEFAULT_STALL_CONFIG: StallDetectorConfig = {
  noProgressTurns: 8,
  repetitionOrErrorRatio: 0.45,
  contestedThreshold: 2,
  semanticLoopThreshold: 2,
  branchBudgetRatio: 0.35,
  minTurnsForBudgetStall: 3,
};

export interface StallEvaluationInput {
  turnIndex: number;
  toolSignatures: string[];
  hadError: boolean;
  totalCostUsd: number;
  maxJobCostUsd: number;
  observedVerifiedCount: number;
  contestedCount: number;
  semanticLoopBlocks: number;
}

export interface StallEvaluationResult {
  stalled: boolean;
  trigger?: "no_progress_repetition" | "contested_hallucination_loop" | "branch_budget_share";
  reason?: string;
}

/**
 * Evaluates whether a solver worker is stuck on a unproductive branch (DESIGN.md §6.3).
 */
export class StallDetector {
  private readonly cfg: StallDetectorConfig;
  private lastProgressTurn = 0;
  private lastObservedCount = 0;
  private branchStartTurn = 0;
  private branchBaseCostUsd = 0;
  private branchBaseContested = 0;
  private branchBaseSemanticLoops = 0;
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
  }): void {
    this.branchStartTurn = params.turnIndex;
    this.lastProgressTurn = params.turnIndex;
    this.lastObservedCount = params.observedVerifiedCount;
    this.branchBaseCostUsd = params.totalCostUsd;
    this.branchBaseContested = params.contestedCount;
    this.branchBaseSemanticLoops = params.semanticLoopBlocks;
    this.windowEntries.length = 0;
  }

  evaluateTurn(input: StallEvaluationInput): StallEvaluationResult {
    // Any new observed/verified fact resets the progress clock
    if (input.observedVerifiedCount > this.lastObservedCount) {
      this.lastObservedCount = input.observedVerifiedCount;
      this.lastProgressTurn = input.turnIndex;
      this.windowEntries.length = 0;
      return { stalled: false };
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
    const branchTurns = input.turnIndex - this.branchStartTurn;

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

    // 3. N consecutive turns with zero observed/verified progress + high command repetition or errors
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
