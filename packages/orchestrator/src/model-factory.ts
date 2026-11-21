import { ModelRuntime } from "@earendil-works/pi-coding-agent";
import type { Api, Model } from "@earendil-works/pi-ai";
import type { ModelRef, ModelsConfig } from "@claptheflag/core";

export type ModelTier = "fast" | "memory" | "standard" | "frontier";

export interface ResolvedModelSelection {
  model: Model<Api>;
  thinkingLevel: "off" | "minimal" | "low" | "medium" | "high" | "xhigh";
  label: string;
}

export interface ModelPoolOverrides {
  modelRuntime?: ModelRuntime;
  fast?: ResolvedModelSelection;
  memory?: ResolvedModelSelection;
  standard?: ResolvedModelSelection;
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
}
