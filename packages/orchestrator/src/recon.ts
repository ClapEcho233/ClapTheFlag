import {
  createId,
  nowIso,
  type ChallengeCategory,
  type ChallengeSpec,
  type ClapEventBus,
  type DetectedComponent,
  type ReconProbeResult,
  type ReconReport,
  type Repositories,
  type SandboxImageProfile,
} from "@claptheflag/core";
import type { CveKnowledgeBase } from "@claptheflag/cve-kb";
import type { MemoryAgentRuntime } from "@claptheflag/memory";
import type { SandboxHandle } from "@claptheflag/sandbox";
import type { RunningTargetHandle } from "@claptheflag/adapters";
import type { ModelPool } from "./model-factory.js";

/**
 * Extracts `(product, version)` pairs from HTTP response headers such as
 * `Server: Apache/2.4.49 (Unix)` or `X-Powered-By: PHP/8.1.25`.
 */
function extractComponentsFromHttpHeaders(headers?: Record<string, string>): DetectedComponent[] {
  if (!headers) return [];
  const out: DetectedComponent[] = [];
  const seen = new Set<string>();
  const headerKeys = ["server", "x-powered-by", "x-aspnet-version", "x-generator"];

  for (const key of headerKeys) {
    const val = headers[key];
    if (!val) continue;
    for (const m of val.matchAll(/([A-Za-z][A-Za-z0-9._-]{1,30})\/([0-9][0-9A-Za-z._-]*)/g)) {
      const product = m[1]!.toLowerCase();
      const version = m[2]!;
      const k = `${product}@${version}`;
      if (seen.has(k)) continue;
      seen.add(k);
      out.push({ product, version, sourceFile: `http_header:${key}` });
    }
  }
  return out;
}

async function extractSupplementalManifestComponents(
  sandbox: SandboxHandle,
  files: ReconProbeResult["files"],
): Promise<DetectedComponent[]> {
  const candidates = files
    .filter((f) => {
      const base = f.path.split("/").pop()?.toLowerCase() ?? "";
      return (
        f.sizeBytes > 0 &&
        f.sizeBytes <= 256_000 &&
        (base === "pom.xml" ||
          base === "build.gradle" ||
          base === "build.gradle.kts" ||
          base === "pyproject.toml")
      );
    })
    .slice(0, 6);

  if (candidates.length === 0) return [];

  const out: DetectedComponent[] = [];
  const seen = new Set<string>();
  const add = (product: string, version: string, sourceFile: string) => {
    const p = product.trim().toLowerCase();
    const v = version.trim().replace(/^[\^~>=<!\s]+/, "");
    if (!p || !v || !/^[0-9]/.test(v) || out.length >= 30) return;
    const key = `${p}@${v}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ product: p, version: v, sourceFile });
  };

  for (const f of candidates) {
    let text = "";
    try {
      const buf = await sandbox.readFile(f.path);
      text = buf.toString("utf8");
    } catch {
      continue;
    }
    const base = f.path.split("/").pop()?.toLowerCase() ?? "";

    if (base === "pom.xml") {
      const props = new Map<string, string>();
      const propsBlock = /<properties>([\s\S]*?)<\/properties>/i.exec(text)?.[1] ?? "";
      for (const pm of propsBlock.matchAll(/<([A-Za-z0-9._-]+)>([^<]+)<\/\1>/g)) {
        props.set(pm[1]!, pm[2]!.trim());
      }
      const resolveVal = (raw: string) => {
        const m = /^\$\{([^}]+)\}$/.exec(raw.trim());
        return m ? (props.get(m[1]!) ?? raw.trim()) : raw.trim();
      };
      for (const block of text.matchAll(/<(?:dependency|parent)>([\s\S]*?)<\/(?:dependency|parent)>/gi)) {
        const body = block[1]!;
        const artifact = /<artifactId>([^<]+)<\/artifactId>/i.exec(body)?.[1]?.trim();
        const verRaw = /<version>([^<]+)<\/version>/i.exec(body)?.[1]?.trim();
        if (artifact && verRaw) {
          add(artifact, resolveVal(verRaw), f.path);
        }
      }
    } else if (base === "build.gradle" || base === "build.gradle.kts") {
      for (const m of text.matchAll(
        /\bid\s*\(?\s*['"]([A-Za-z0-9._-]+)['"]\s*\)?\s+version\s+['"]([0-9][A-Za-z0-9._-]*)['"]/g,
      )) {
        add(m[1]!, m[2]!, f.path);
      }
      for (const m of text.matchAll(
        /['"]([A-Za-z0-9._-]+):([A-Za-z0-9._-]+):([0-9][A-Za-z0-9._-]*)['"]/g,
      )) {
        add(m[2]!, m[3]!, f.path);
      }
    } else if (base === "pyproject.toml") {
      for (const m of text.matchAll(/['"]([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([0-9][A-Za-z0-9._-]*)['"]/g)) {
        add(m[1]!, m[2]!, f.path);
      }
    }
  }

  return out;
}

export function selectInitialImageProfile(category: ChallengeCategory): SandboxImageProfile {
  switch (category) {
    case "web":
      return "ctf-web";
    case "pwn":
    case "rev":
      return "ctf-rev-pwn";
    case "crypto":
      return "ctf-crypto";
    default:
      return "ctf-base";
  }
}

function inferCategoryDeterministically(
  challenge: ChallengeSpec,
  probe: ReconProbeResult,
): ChallengeCategory {
  if (challenge.category !== "unknown") return challenge.category;
  if (probe.binaries.length > 0) {
    const desc = challenge.description.toLowerCase();
    return desc.includes("overflow") || desc.includes("pwn") || Boolean(challenge.target?.port)
      ? "pwn"
      : "rev";
  }
  if (probe.targetProbe?.httpStatus !== undefined || challenge.target?.url) {
    return "web";
  }
  const names = probe.files.map((f) => f.path.toLowerCase()).join(" ");
  if (/\.(pcap|pcapng|mem|raw|vmem|dd)\b/.test(names)) return "forensics";
  if (/(rsa|aes|cipher|encrypt|sage|mod|elliptic)/.test(`${names} ${challenge.description.toLowerCase()}`)) {
    return "crypto";
  }
  return "misc";
}

function recommendImageFromProbe(
  challenge: ChallengeSpec,
  inferredCategory: ChallengeCategory,
  probe: ReconProbeResult,
): SandboxImageProfile {
  const base = selectInitialImageProfile(inferredCategory);
  if (base !== "ctf-base") {
    return base;
  }

  // Upgrade forensics/misc containers proactively when Phase 0 probe finds embedded artifacts
  // requiring specialized static/crypto/web toolchains.
  if (probe.binaries.length > 0) {
    return "ctf-rev-pwn";
  }
  const hasRevArtifact = probe.files.some(
    (f) =>
      /\.(exe|dll|elf|so|ko|pyc|apk|dex|wasm)$/i.test(f.path) ||
      /(ELF|PE32|Mono\/\.Net|Mach-O|Dalvik)/i.test(f.fileType),
  );
  if (hasRevArtifact) {
    return "ctf-rev-pwn";
  }
  if (probe.targetProbe?.httpStatus !== undefined || Boolean(challenge.target?.url)) {
    return "ctf-web";
  }
  const hasCryptoArtifact = probe.files.some((f) => /\.sage$/i.test(f.path));
  if (hasCryptoArtifact) {
    return "ctf-crypto";
  }
  return "ctf-base";
}

function parseProbeJson(stdout: string): ReconProbeResult {
  const lines = stdout
    .trim()
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      const parsed = JSON.parse(lines[i]!) as Partial<ReconProbeResult>;
      if (Array.isArray(parsed.files)) {
        return {
          files: parsed.files,
          binaries: Array.isArray(parsed.binaries) ? parsed.binaries : [],
          components: Array.isArray(parsed.components) ? parsed.components : [],
          targetProbe: parsed.targetProbe,
          rawSummary: parsed.rawSummary ?? `files=${parsed.files.length}`,
        };
      }
    } catch {
      // try previous line
    }
  }
  return {
    files: [],
    binaries: [],
    components: [],
    rawSummary: stdout.trim().slice(0, 300) || "empty probe",
  };
}

export interface RunPhase0ReconOptions {
  jobId: string;
  workerId: string;
  challenge: ChallengeSpec;
  sandbox: SandboxHandle;
  target?: RunningTargetHandle;
  repos: Repositories;
  memory: MemoryAgentRuntime;
  eventBus: ClapEventBus;
  modelPool?: ModelPool;
  /** Optional embedded CVE knowledge base for automatic Phase 0 component CVE pre-lookup */
  cveKb?: CveKnowledgeBase;
  /** Allows falling back to ctf-base if specialized layered image is not yet built locally */
  hasImage?: (profile: SandboxImageProfile) => Promise<boolean>;
}

/**
 * Phase 0 Deterministic Recon:
 * 1. Runs `/opt/claptheflag/recon_probe.py` (0 LLM tokens) inside container
 * 2. Persists untouched output to `tool_traces` and writes deterministic `observed` ledger entries
 * 3. Infers category & image profile (without injecting prescriptive solving playbooks)
 * 4. Writes initial Living Brief snapshot into `memory_briefs`
 */
export async function runPhase0Recon(opts: RunPhase0ReconOptions): Promise<ReconReport> {
  const { jobId, workerId, challenge, sandbox, target, repos, memory, eventBus } = opts;
  const cmdParts = ["python3 /opt/claptheflag/recon_probe.py"];
  if (target?.url) cmdParts.push(`--target-url '${target.url.replace(/'/g, `'\\''`)}'`);
  if (target?.host) cmdParts.push(`--target-host '${target.host.replace(/'/g, `'\\''`)}'`);
  if (target?.port) cmdParts.push(`--target-port ${target.port}`);

  const probeCmd = `if [ -f /opt/claptheflag/recon_probe.py ]; then ${cmdParts.join(" ")}; else ls -la /work; fi`;
  const execRes = await sandbox.exec(probeCmd, { timeoutMs: 20_000, maxOutputBytes: 64_000 });
  const rawOutput = execRes.stdout || execRes.combined || "(no output)";

  const traceId = createId("tc");
  repos.toolTraces.insert({
    id: traceId,
    jobId,
    workerId,
    turnIndex: 0,
    toolName: "recon_probe",
    argsJson: JSON.stringify({ command: probeCmd }),
    rawOutput,
    exitCode: execRes.exitCode ?? 0,
    durationMs: execRes.durationMs,
    signalScore: 6,
    injectionRisk: "none",
    curatedAt: nowIso(),
    createdAt: nowIso(),
  });

  const probe = parseProbeJson(rawOutput);
  const keyObservations: string[] = [];

  // Record deterministic observed facts directly with exact quotes from rawOutput
  if (probe.files.length > 0) {
    const firstFile = probe.files[0]!;
    const fileList = probe.files
      .slice(0, 20)
      .map((f) => `${f.path} (${f.sizeBytes}B, ${f.fileType.slice(0, 60)})`)
      .join("; ");
    keyObservations.push(`Files: ${fileList}`);
    memory.ledger.upsertEntry({
      jobId,
      scope: "shared_ground_truth",
      epistemicStatus: "observed",
      kind: "environment",
      topic: "workspace_files",
      claim: `Workspace contains ${probe.files.length} file(s): ${fileList}`,
      citations: [{ traceId, exactQuote: firstFile.path }],
      sourceWorkerId: workerId,
      actor: "recon",
    });
  }

  for (const bin of probe.binaries) {
    const desc = `${bin.path} (arch=${bin.arch ?? "?"}) ${bin.checksec ?? ""}`.trim();
    keyObservations.push(`Binary: ${desc.slice(0, 180)}`);
    memory.ledger.upsertEntry({
      jobId,
      scope: "shared_ground_truth",
      epistemicStatus: "observed",
      kind: "environment",
      topic: `binary:${bin.path}`,
      claim: desc.slice(0, 400),
      citations: [{ traceId, exactQuote: bin.path }],
      sourceWorkerId: workerId,
      actor: "recon",
    });
  }

  const headerComponents = extractComponentsFromHttpHeaders(probe.targetProbe?.headers);
  const supplementalComponents = await extractSupplementalManifestComponents(sandbox, probe.files);
  let manifestTraceId: string | undefined;
  if (supplementalComponents.length > 0) {
    manifestTraceId = createId("tc");
    repos.toolTraces.insert({
      id: manifestTraceId,
      jobId,
      workerId,
      turnIndex: 0,
      toolName: "recon_manifest",
      argsJson: JSON.stringify({ files: [...new Set(supplementalComponents.map((c) => c.sourceFile))] }),
      rawOutput: JSON.stringify(supplementalComponents),
      exitCode: 0,
      durationMs: 0,
      signalScore: 5,
      injectionRisk: "none",
      curatedAt: nowIso(),
      createdAt: nowIso(),
    });
  }

  const componentTraceIds = new Map<string, string>();
  const allComponents: DetectedComponent[] = [];
  const seenComp = new Set<string>();
  const registerComp = (c: DetectedComponent, tid: string) => {
    const k = `${c.product.toLowerCase()}@${c.version}`;
    if (seenComp.has(k)) return;
    seenComp.add(k);
    allComponents.push(c);
    componentTraceIds.set(k, tid);
  };
  for (const c of probe.components) registerComp(c, traceId);
  for (const hc of headerComponents) registerComp(hc, traceId);
  for (const sc of supplementalComponents) registerComp(sc, manifestTraceId ?? traceId);

  if (allComponents.length <= 5) {
    for (const comp of allComponents) {
      const cid = componentTraceIds.get(`${comp.product.toLowerCase()}@${comp.version}`) ?? traceId;
      keyObservations.push(`Component: ${comp.product}@${comp.version} (${comp.sourceFile})`);
      memory.ledger.upsertEntry({
        jobId,
        scope: "shared_ground_truth",
        epistemicStatus: "observed",
        kind: "environment",
        topic: `component:${comp.product}`,
        claim: `Detected ${comp.product} version ${comp.version} in ${comp.sourceFile}`,
        citations: [{ traceId: cid, exactQuote: comp.version }],
        sourceWorkerId: workerId,
        actor: "recon",
      });
    }
  } else {
    const firstComp = allComponents[0]!;
    const firstCid = componentTraceIds.get(`${firstComp.product.toLowerCase()}@${firstComp.version}`) ?? traceId;
    const compSummary = allComponents
      .slice(0, 15)
      .map((c) => `${c.product}@${c.version}`)
      .join(", ");
    const suffix = allComponents.length > 15 ? ` (+${allComponents.length - 15} more)` : "";
    keyObservations.push(`Components (${allComponents.length}): ${compSummary}${suffix}`);
    memory.ledger.upsertEntry({
      jobId,
      scope: "shared_ground_truth",
      epistemicStatus: "observed",
      kind: "environment",
      topic: "detected_components",
      claim: `Detected ${allComponents.length} software components: ${compSummary}${suffix}`,
      citations: [{ traceId: firstCid, exactQuote: firstComp.version }],
      sourceWorkerId: workerId,
      actor: "recon",
    });
  }

  // Phase 0 automatic CVE pre-lookup for every detected (product, version)
  if (opts.cveKb && allComponents.length > 0) {
    const recordedCves = new Set<string>();
    for (const comp of allComponents) {
      try {
        const hits = await opts.cveKb.search({
          product: comp.product,
          version: comp.version,
          topK: 3,
        });
        for (const hit of hits) {
          if (!hit.versionMatched || recordedCves.has(hit.entry.cveId)) continue;
          recordedCves.add(hit.entry.cveId);
          const e = hit.entry;
          const cid = componentTraceIds.get(`${comp.product.toLowerCase()}@${comp.version}`) ?? traceId;
          const leadText =
            `${e.cveId} matches ${comp.product}@${comp.version} (affected ${e.affectedVersions}` +
            `${e.cvss !== undefined ? `, CVSS ${e.cvss.toFixed(1)}` : ""}): ${e.summary}` +
            (e.exploitNotes ? ` Notes: ${e.exploitNotes}` : "");
          keyObservations.push(`CVE Lead: ${e.cveId} (${comp.product}@${comp.version})`);
          memory.ledger.upsertEntry({
            jobId,
            scope: "shared_ground_truth",
            epistemicStatus: "observed",
            kind: "cve_lead",
            topic: `cve:${e.cveId}`,
            claim: leadText,
            citations: [{ traceId: cid, exactQuote: comp.version }],
            sourceWorkerId: workerId,
            actor: "recon",
          });
        }
      } catch {
        // Non-fatal CVE KB lookup error
      }
    }
  }

  if (probe.targetProbe) {
    const tp = probe.targetProbe;
    const endpointParts: string[] = [];
    if (target?.url) endpointParts.push(target.url);
    else if (target?.host && target?.port) endpointParts.push(`${target.host}:${target.port}`);
    else if (target?.host) endpointParts.push(target.host);
    const endpointLabel = endpointParts.length > 0 ? ` ${endpointParts.join(" / ")}` : "";

    const parts: string[] = [];
    if (tp.httpStatus !== undefined) parts.push(`http=${tp.httpStatus}`);
    if (tp.headers && Object.keys(tp.headers).length > 0) {
      parts.push(`headers=${JSON.stringify(tp.headers).slice(0, 220)}`);
    }
    if (tp.banner && tp.banner.trim()) {
      parts.push(`banner=${JSON.stringify(tp.banner.trim().slice(0, 260))}`);
    }
    if (tp.bodySnippet && tp.bodySnippet.trim()) {
      parts.push(`body=${JSON.stringify(tp.bodySnippet.replace(/\s+/g, " ").trim().slice(0, 280))}`);
    }
    const summary = tp.reachable
      ? `Target${endpointLabel} reachable (${parts.join(", ") || "tcp ok"})`
      : `Target${endpointLabel} probe failed: ${tp.banner ?? "unreachable"}`;
    keyObservations.push(summary);
    memory.ledger.upsertEntry({
      jobId,
      scope: "shared_ground_truth",
      epistemicStatus: "observed",
      kind: "environment",
      topic: "target_probe",
      claim: summary,
      citations: [{ traceId, exactQuote: String(tp.reachable) }],
      sourceWorkerId: workerId,
      actor: "recon",
    });
  }

  const inferredCategory = inferCategoryDeterministically(challenge, probe);
  let recommendedImage = recommendImageFromProbe(challenge, inferredCategory, probe);
  if (recommendedImage !== sandbox.imageProfile && recommendedImage !== "ctf-base" && opts.hasImage) {
    const exists = await opts.hasImage(recommendedImage);
    if (!exists) {
      recommendedImage = sandbox.imageProfile;
    }
  }

  // Seed initial deterministic Living Brief anchored on observed recon facts
  const initialBrief = memory.ledger.renderDeterministicBrief(jobId, ["shared_ground_truth"]);
  memory.ledger.updateLivingBrief(
    jobId,
    "shared_ground_truth",
    initialBrief,
    repos.memory.listLedgerByJob(jobId).map((e) => e.id),
  );

  const report: ReconReport = {
    inferredCategory,
    recommendedImage,
    summary: `Recon complete (${inferredCategory}, image=${recommendedImage}): ${probe.rawSummary}`,
    keyObservations,
    detectedComponents: allComponents,
    probeTraceId: traceId,
  };

  eventBus.emit("job.recon_completed", { jobId, report });
  return report;
}
