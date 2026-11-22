import { ModelRuntime } from "@earendil-works/pi-coding-agent";
import type { Api, Model } from "@earendil-works/pi-ai";
import type { AvailableModelOption, ModelRef, ModelsConfig } from "@claptheflag/core";

export { ModelRuntime } from "@earendil-works/pi-coding-agent";
export { fauxAssistantMessage, fauxProvider, fauxToolCall } from "@earendil-works/pi-ai";

export type ModelTier = "fast" | "memory" | "standard" | "commander" | "frontier";

export type ThinkingLevel = "off" | "minimal" | "low" | "medium" | "high" | "xhigh";

export interface ResolvedModelSelection {
  model: Model<Api>;
  thinkingLevel: ThinkingLevel;
  label: string;
}

export interface ModelPoolOverrides {
  modelRuntime?: ModelRuntime;
  fast?: ResolvedModelSelection;
  memory?: ResolvedModelSelection;
  standard?: ResolvedModelSelection;
  commander?: ResolvedModelSelection;
  frontier?: ResolvedModelSelection[];
}

export class ModelPool {
  constructor(
    readonly runtime: ModelRuntime,
    private readonly config: ModelsConfig,
    private readonly overrides: ModelPoolOverrides = {},
  ) {}

  static async create(
    config: ModelsConfig,
    overrides: ModelPoolOverrides = {},
  ): Promise<ModelPool> {
    const runtime =
      overrides.modelRuntime ??
      (await ModelRuntime.create({
        refreshOnCreate: false,
        allowModelNetwork: false,
        modelsPath: null,
      }));

    // Register any user-configured custom OpenAI-compatible gateways
    for (const custom of config.customProviders) {
      const apiKey = process.env[custom.apiKeyEnv] || custom.apiKeyEnv;
      runtime.registerProvider(custom.name, {
        name: custom.name,
        baseUrl: custom.baseUrl,
        apiKey,
        api: custom.api as Api,
        models: custom.models?.map((m) => ({
          id: m.id,
          name: m.name ?? m.id,
          reasoning: m.reasoning,
          input: ["text", "image"] as ("text" | "image")[],
          contextWindow: m.contextWindow,
          maxTokens: m.maxTokens,
          cost: m.cost ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
          ...(m.compat ? { compat: m.compat } : {}),
        })),
      });
    }

    return new ModelPool(runtime, config, overrides);
  }

  private resolveRef(ref: ModelRef, defaultThinking: ResolvedModelSelection["thinkingLevel"]): ResolvedModelSelection {
    const model = this.runtime.getModel(ref.provider, ref.model);
    if (!model) {
      throw new Error(
        `Model '${ref.provider}/${ref.model}' not found in pi-ai catalog or customProviders. ` +
          `Check config/models.yaml or register it under customProviders.`,
      );
    }
    return {
      model,
      thinkingLevel: ref.thinkingLevel ?? defaultThinking,
      label: `${ref.provider}/${ref.model}`,
    };
  }

  getTier(tier: "fast" | "memory" | "standard"): ResolvedModelSelection {
    const override = this.overrides[tier];
    if (override) return override;
    const defaultThinking = tier === "standard" ? "medium" : "off";
    return this.resolveRef(this.config.tiers[tier], defaultThinking);
  }

  getFrontierPool(): ResolvedModelSelection[] {
    if (this.overrides.frontier && this.overrides.frontier.length > 0) {
      return this.overrides.frontier;
    }
    return this.config.tiers.frontier.map((ref) => this.resolveRef(ref, "high"));
  }

  getCommanderSelection(): ResolvedModelSelection {
    if (this.overrides.commander) return this.overrides.commander;
    if (this.config.tiers.commander) {
      return this.resolveRef(this.config.tiers.commander, "medium");
    }
    return this.getTier("standard");
  }

  listAvailableModels(): AvailableModelOption[] {
    const out: AvailableModelOption[] = [];
    const seen = new Set<string>();
    const push = (tier: string, ref: ModelRef, defaultThinking: ThinkingLevel) => {
      const id = `${ref.provider}/${ref.model}`;
      const key = `${tier}:${id}:${ref.thinkingLevel ?? defaultThinking}`;
      if (seen.has(key)) return;
      seen.add(key);
      out.push({
        id,
        provider: ref.provider,
        model: ref.model,
        tier,
        thinkingLevel: ref.thinkingLevel ?? defaultThinking,
      });
    };

    push("fast", this.config.tiers.fast, "off");
    push("memory", this.config.tiers.memory, "off");
    push("standard", this.config.tiers.standard, "medium");
    if (this.config.tiers.commander) {
      push("commander", this.config.tiers.commander, "medium");
    }
    this.config.tiers.frontier.forEach((ref, idx) =>
      push(idx === 0 ? "frontier" : `frontier:${idx}`, ref, "high"),
    );
    return out;
  }

  /**
   * Resolves a tier name (`fast`, `memory`, `standard`, `commander`, `frontier`, `frontier:1`)
   * or explicit `provider/model` string into a `ResolvedModelSelection`.
   */
  resolveSelection(target: string, thinkingOverride?: ThinkingLevel): ResolvedModelSelection {
    const clean = target.trim();
    let sel: ResolvedModelSelection;
    if (clean === "fast" || clean === "memory" || clean === "standard") {
      sel = this.getTier(clean);
    } else if (clean === "commander") {
      sel = this.getCommanderSelection();
    } else if (clean === "frontier" || clean.startsWith("frontier:")) {
      const pool = this.getFrontierPool();
      const idx = clean.includes(":") ? Number(clean.split(":")[1]) : 0;
      const chosen = pool[Number.isFinite(idx) && idx >= 0 ? idx : 0] ?? pool[0];
      if (!chosen) throw new Error("No frontier models configured");
      sel = chosen;
    } else if (clean.includes("/")) {
      const slashIdx = clean.indexOf("/");
      const provider = clean.slice(0, slashIdx);
      const modelId = clean.slice(slashIdx + 1);
      // Match existing overrides first (useful for fauxProvider tests)
      const allOverrides = [
        this.overrides.fast,
        this.overrides.memory,
        this.overrides.standard,
        this.overrides.commander,
        ...(this.overrides.frontier ?? []),
      ].filter((x): x is ResolvedModelSelection => Boolean(x));
      const matchedOverride = allOverrides.find((o) => o.label === clean);
      if (matchedOverride) {
        sel = matchedOverride;
      } else {
        sel = this.resolveRef({ provider, model: modelId }, thinkingOverride ?? "medium");
      }
    } else {
      throw new Error(
        `Unknown model target '${target}'. Use a tier (fast/standard/frontier) or 'provider/model'.`,
      );
    }
    return thinkingOverride ? { ...sel, thinkingLevel: thinkingOverride } : sel;
  }
}
