import { execFile, spawn } from "node:child_process";
import {
  cpSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, relative } from "node:path";
import { promisify } from "node:util";
import {
  parseYaml,
  stringifyYaml,
  type SandboxConfig,
} from "@claptheflag/core";
import type { RunningTargetHandle } from "./types.js";

const execFileAsync = promisify(execFile);

function expandHome(p: string): string {
  return p.startsWith("~/") ? join(homedir(), p.slice(2)) : p;
}

/**
 * Rewrites official Docker Hub base images in Dockerfile `FROM` lines to use a configured mirror prefix
 * (e.g. `FROM alpine:latest` -> `FROM m.daocloud.io/docker.io/library/alpine:latest`),
 * adds an automatic Debian EOL (`archive.debian.org`) fallback for legacy `apt`/`apt-get update` steps,
 * and optionally injects Ubuntu APT / PyPI mirrors.
 */
export function rewriteDockerfileMirrors(
  content: string,
  mirrorPrefix: string,
  aptMirror = "",
  pipIndexUrl = "",
): string {
  let out = content;
  if (mirrorPrefix) {
    const normalizedPrefix = mirrorPrefix.endsWith("/") ? mirrorPrefix : `${mirrorPrefix}/`;
    out = out.replace(
      /^(\s*FROM\s+(?:--platform=\S+\s+)?)([a-z0-9_.-]+(?::[^\s]+)?)(?=\s|$)/gim,
      (_full, lead: string, image: string) => {
        if (image.toLowerCase() === "scratch" || image.includes("/") || image.includes("$")) {
          return `${lead}${image}`;
        }
        return `${lead}${normalizedPrefix}${image}`;
      },
    );
  }
  if (pipIndexUrl && /\bpip3?\s+install\b/i.test(out) && !/PIP_INDEX_URL=/i.test(out)) {
    const cleanPip = pipIndexUrl.trim();
    out = out.replace(/^(\s*FROM\s+[^\r\n]+)$/im, `$1\nENV PIP_INDEX_URL="${cleanPip}"`);
  }
  if (aptMirror && /\bubuntu\b/i.test(out) && /\bapt(?:-get)?\s+update\b/i.test(out)) {
    const cleanMirror = aptMirror.replace(/\/+$/, "");
    const sedPrefix =
      `sed -i 's|http://archive.ubuntu.com/ubuntu|${cleanMirror}|g; s|http://security.ubuntu.com/ubuntu|${cleanMirror}|g' /etc/apt/sources.list /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true && `;
    out = out.replace(/(\bapt(?:-get)?\s+update\b)/i, `${sedPrefix}$1`);
  } else if (/\bapt(?:-get)?\s+update\b/i.test(out) && !/\bubuntu\b/i.test(out)) {
    // Graceful fallback for EOL Debian images (buster/stretch/bullseye) where deb.debian.org returns 404
    const eolFallback =
      `(apt-get update || (sed -i 's|http://deb.debian.org/debian|http://archive.debian.org/debian|g; s|https://deb.debian.org/debian|http://archive.debian.org/debian|g; s|http://security.debian.org/debian-security|http://archive.debian.org/debian-security|g; /buster-updates/d; /stretch-updates/d' /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null || true; apt-get -o Acquire::Check-Valid-Until=false update))`;
    out = out.replace(/\bapt(?:-get)?\s+update\b/i, eolFallback);
  }
  return out;
}

/**
 * Isolates a benchmark docker-compose file for safe concurrent evaluation:
 * - Removes fixed `container_name` and host `ports` bindings to prevent collisions
 * - Moves all services onto an isolated per-job external network while preserving
 *   their original service/container DNS aliases plus any optional extra DNS aliases (e.g. NYU `box`).
 */
export function isolateComposeYaml(
  rawYaml: string,
  networkName: string,
  extraAliases: string[] = [],
): string {
  const doc = parseYaml(rawYaml) as Record<string, any>;
  if (!doc || typeof doc !== "object" || !doc.services || typeof doc.services !== "object") {
    return rawYaml;
  }

  const serviceEntries = Object.entries(doc.services);
  serviceEntries.forEach(([svcName, svcRaw], idx) => {
    if (!svcRaw || typeof svcRaw !== "object") return;
    const svc = svcRaw as Record<string, any>;
    const aliases = new Set<string>([svcName]);
    if (typeof svc.container_name === "string" && svc.container_name.trim()) {
      aliases.add(svc.container_name.trim());
    }
    // Attach extra benchmark host aliases (like NYU `box`) to the primary service
    if (idx === 0) {
      for (const a of extraAliases) {
        if (a && a.trim()) aliases.add(a.trim());
      }
    }
    delete svc.container_name;
    delete svc.ports;
    svc.networks = {
      [networkName]: {
        aliases: [...aliases],
      },
    };
  });

  doc.networks = {
    [networkName]: {
      external: true,
    },
  };

  return stringifyYaml(doc);
}

export function rewriteDockerfilesRecursively(
  rootDir: string,
  mirrorPrefix: string,
  aptMirror = "",
  pipIndexUrl = "",
): void {
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === ".git" || entry.name === "node_modules") continue;
        walk(full);
      } else if (entry.isFile() && /^dockerfile(\..+)?$/i.test(entry.name)) {
        const original = readFileSync(full, "utf8");
        const rewritten = rewriteDockerfileMirrors(original, mirrorPrefix, aptMirror, pipIndexUrl);
        if (rewritten !== original) {
          writeFileSync(full, rewritten, "utf8");
        }
      }
    }
  };
  walk(rootDir);
}

function buildSshBaseArgs(sandbox: SandboxConfig): { args: string[]; target: string } {
  const { host, port, username, privateKeyPath } = sandbox.remoteSsh;
  if (!host || !username) {
    throw new Error("remote_ssh backend requires remoteSsh.host and remoteSsh.username");
  }
  return {
    args: [
      "-i",
      expandHome(privateKeyPath),
      "-p",
      String(port),
      "-o",
      "BatchMode=yes",
    ],
    target: `${username}@${host}`,
  };
}

async function runRemoteSsh(
  sandbox: SandboxConfig,
  command: string,
  timeoutMs = 180_000,
): Promise<string> {
  const ssh = buildSshBaseArgs(sandbox);
  const { stdout } = await execFileAsync("ssh", [...ssh.args, ssh.target, command], {
    timeout: timeoutMs,
    maxBuffer: 10 * 1024 * 1024,
  });
  return stdout;
}

async function uploadDirOverSsh(
  sandbox: SandboxConfig,
  localDir: string,
  remoteDir: string,
): Promise<void> {
  const ssh = buildSshBaseArgs(sandbox);
  const remoteCmd = `mkdir -p '${remoteDir}' && tar -xf - -C '${remoteDir}'`;
  await new Promise<void>((resolveDone, rejectDone) => {
    const tarProc = spawn("tar", ["-C", localDir, "-cf", "-", "."], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    const sshProc = spawn("ssh", [...ssh.args, ssh.target, remoteCmd], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stderr = "";
    tarProc.stderr.on("data", (d) => {
      stderr += String(d);
    });
    sshProc.stderr.on("data", (d) => {
      stderr += String(d);
    });
    tarProc.stdout.pipe(sshProc.stdin);
    tarProc.on("error", rejectDone);
    sshProc.on("error", rejectDone);
    sshProc.on("close", (code) => {
      if (code === 0) resolveDone();
      else rejectDone(new Error(`SSH target upload failed (code=${code}): ${stderr.trim()}`));
    });
  });
}

export interface StartIsolatedComposeTargetOptions {
  jobId: string;
  taskDir: string;
  composeFile: string;
  host?: string;
  port?: number;
  url?: string;
  extraAliases?: string[];
  excludeTopDirs?: string[];
  sandboxConfig?: SandboxConfig;
}

/**
 * Starts an isolated per-job Docker Compose target (on either local Docker or remote SSH Docker)
 * attached to a dedicated `--internal` network so solver containers can reach the target without internet access.
 */
export async function startIsolatedComposeTarget(
  opts: StartIsolatedComposeTargetOptions,
): Promise<RunningTargetHandle> {
  const safeJob = opts.jobId.replace(/[^a-z0-9_]/gi, "").toLowerCase();
  const projectName = `ctf_eval_${safeJob}`;
  const networkName = `ctf_net_${safeJob}`;

  const env: Record<string, string> = {};
  if (opts.host) env.TARGET_HOST = opts.host;
  if (opts.port) env.TARGET_PORT = String(opts.port);
  if (opts.url) env.TARGET_URL = opts.url;

  const targetStageDir = mkdtempSync(join(tmpdir(), `ctf-target-${safeJob}-`));
  const composeRelPath = relative(opts.taskDir, opts.composeFile).split("\\").join("/");
  const stagedComposePath = join(targetStageDir, composeRelPath);
  const excluded = new Set(
    opts.excludeTopDirs ?? ["solution", "solutions", "metadata", ".git"],
  );

  try {
    cpSync(opts.taskDir, targetStageDir, {
      recursive: true,
      filter: (src) => {
        const rel = relative(opts.taskDir, src);
        if (!rel) return true;
        const top = rel.split(/[\\/]/)[0] ?? "";
        return !excluded.has(top);
      },
    });

    const mirrorPrefix = opts.sandboxConfig?.targetImageMirrorPrefix ?? "";
    const aptMirror = opts.sandboxConfig?.targetAptMirror ?? "";
    const pipIndexUrl = opts.sandboxConfig?.targetPipIndexUrl ?? "";
    rewriteDockerfilesRecursively(targetStageDir, mirrorPrefix, aptMirror, pipIndexUrl);

    const isolatedYaml = isolateComposeYaml(
      readFileSync(stagedComposePath, "utf8"),
      networkName,
      opts.extraAliases,
    );
    writeFileSync(stagedComposePath, isolatedYaml, "utf8");

    const sandboxCfg = opts.sandboxConfig;
    if (sandboxCfg?.backend === "remote_ssh") {
      const remoteDir = `/tmp/claptheflag-targets/${safeJob}`;
      const cleanupRemote = async () => {
        try {
          await runRemoteSsh(
            sandboxCfg,
            `docker compose -p '${projectName}' -f '${remoteDir}/${composeRelPath}' down -v --remove-orphans >/dev/null 2>&1 || true; ` +
              `docker network rm '${networkName}' >/dev/null 2>&1 || true; ` +
              `rm -rf '${remoteDir}'`,
            60_000,
          );
        } catch {
          // ignore cleanup errors
        }
      };

      await uploadDirOverSsh(sandboxCfg, targetStageDir, remoteDir);
      rmSync(targetStageDir, { recursive: true, force: true });

      try {
        await runRemoteSsh(
          sandboxCfg,
          `docker network create --internal '${networkName}' >/dev/null && ` +
            `docker compose -p '${projectName}' -f '${remoteDir}/${composeRelPath}' up -d --build --force-recreate && ` +
            `sleep 2`,
          240_000,
        );
      } catch (err) {
        await cleanupRemote();
        throw err;
      }

      return {
        networkName,
        host: opts.host,
        port: opts.port,
        url: opts.url,
        env,
        cleanup: cleanupRemote,
      };
    }

    // Local Docker execution path
    await execFileAsync("docker", ["network", "create", "--internal", networkName]);
    await execFileAsync("docker", [
      "compose",
      "-p",
      projectName,
      "-f",
      stagedComposePath,
      "up",
      "-d",
      "--build",
      "--force-recreate",
    ]);

    return {
      networkName,
      host: opts.host,
      port: opts.port,
      url: opts.url,
      env,
      cleanup: async () => {
        try {
          await execFileAsync("docker", [
            "compose",
            "-p",
            projectName,
            "-f",
            stagedComposePath,
            "down",
            "-v",
            "--remove-orphans",
          ]);
        } catch {
          // ignore
        }
        try {
          await execFileAsync("docker", ["network", "rm", networkName]);
        } catch {
          // ignore
        }
        rmSync(targetStageDir, { recursive: true, force: true });
      },
    };
  } catch (err) {
    rmSync(targetStageDir, { recursive: true, force: true });
    throw err;
  }
}
