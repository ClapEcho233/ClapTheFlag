import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, posix } from "node:path";
import { PassThrough, type Readable } from "node:stream";
import type Docker from "dockerode";
import {
  createId,
  resolveImageTag,
  type SandboxConfig,
  type SandboxImageProfile,
} from "@claptheflag/core";
import {
  extractSingleFileFromTar,
  packDirectoryToTar,
  packSingleFileToTar,
} from "./archive.js";
import { createDockerClient } from "./docker-client.js";
import { shellQuote, TmuxTtyManager } from "./tty.js";
import type {
  ExecOptions,
  ExecResult,
  SandboxCreateOptions,
  SandboxHandle,
  SandboxProvider,
  TtySendOptions,
} from "./types.js";

function normalizeContainerPath(inputPath: string): string {
  const clean = inputPath.replace(/\\/g, "/");
  if (clean.startsWith("/")) {
    return posix.normalize(clean);
  }
  return posix.normalize(posix.join("/work", clean));
}

export class DockerSandboxHandle implements SandboxHandle {
  readonly id: string;
  readonly containerId: string;
  readonly imageProfile: SandboxImageProfile;
  private readonly tty: TmuxTtyManager;
  private destroyed = false;

  constructor(
    id: string,
    private readonly container: Docker.Container,
    imageProfile: SandboxImageProfile,
    private readonly defaultTimeoutMs: number,
    private readonly defaultMaxOutputBytes: number,
  ) {
    this.id = id;
    this.containerId = container.id;
    this.imageProfile = imageProfile;
    this.tty = new TmuxTtyManager((cmd, opts) => this.exec(cmd, opts));
  }

  async exec(command: string, options?: ExecOptions): Promise<ExecResult> {
    if (this.destroyed) {
      throw new Error(`Sandbox ${this.id} has already been destroyed`);
    }
    const start = Date.now();
    const timeoutMs = options?.timeoutMs ?? this.defaultTimeoutMs;
    const maxBytes = options?.maxOutputBytes ?? this.defaultMaxOutputBytes;
    const cwd = options?.cwd ? normalizeContainerPath(options.cwd) : "/work";

    const envList: string[] = [];
    if (options?.env) {
      for (const [k, v] of Object.entries(options.env)) {
        envList.push(`${k}=${v}`);
      }
    }

    const exec = await this.container.exec({
      Cmd: ["bash", "-lc", command],
      WorkingDir: cwd,
      AttachStdout: true,
      AttachStderr: true,
      Tty: false,
      Env: envList.length > 0 ? envList : undefined,
    });

    const stream = await exec.start({ hijack: true, stdin: false });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    const combinedChunks: Buffer[] = [];
    let totalBytes = 0;
    let truncated = false;
    let timedOut = false;

    const stdoutSink = new PassThrough();
    const stderrSink = new PassThrough();

    const capture = (target: Buffer[], chunk: Buffer) => {
      options?.onData?.(chunk);
      if (totalBytes >= maxBytes) {
        truncated = true;
        return;
      }
      const remaining = maxBytes - totalBytes;
      const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
      if (chunk.length > remaining) truncated = true;
      totalBytes += slice.length;
      target.push(slice);
      combinedChunks.push(slice);
    };

    stdoutSink.on("data", (chunk: Buffer) => capture(stdoutChunks, chunk));
    stderrSink.on("data", (chunk: Buffer) => capture(stderrChunks, chunk));

    this.container.modem.demuxStream(stream, stdoutSink, stderrSink);

    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const finish = (err?: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        options?.signal?.removeEventListener("abort", onAbort);
        stream.destroy();
        if (err) reject(err);
        else resolve();
      };

      const onAbort = () => {
        timedOut = true;
        finish();
      };

      const timer = setTimeout(() => {
        timedOut = true;
        finish();
      }, timeoutMs);

      if (options?.signal) {
        if (options.signal.aborted) {
          onAbort();
          return;
        }
        options.signal.addEventListener("abort", onAbort, { once: true });
      }

      stream.on("end", () => finish());
      stream.on("close", () => finish());
      stream.on("error", (err: Error) => finish(err));
    });

    let exitCode: number | null = null;
    if (!timedOut) {
      try {
        const inspect = await exec.inspect();
        exitCode = typeof inspect.ExitCode === "number" ? inspect.ExitCode : null;
      } catch {
        exitCode = null;
      }
    }

    const stdout = Buffer.concat(stdoutChunks).toString("utf8");
    const stderr = Buffer.concat(stderrChunks).toString("utf8");
    const combined = Buffer.concat(combinedChunks).toString("utf8");

    return {
      stdout,
      stderr,
      combined,
      exitCode,
      timedOut,
      durationMs: Date.now() - start,
      truncated,
    };
  }

  async readFile(containerPath: string): Promise<Buffer> {
    const abs = normalizeContainerPath(containerPath);
    const stream = (await this.container.getArchive({ path: abs })) as unknown as Readable;
    return extractSingleFileFromTar(stream);
  }

  async writeFile(containerPath: string, content: string | Buffer): Promise<void> {
    const abs = normalizeContainerPath(containerPath);
    const dir = posix.dirname(abs);
    await this.mkdir(dir);
    const buf = typeof content === "string" ? Buffer.from(content, "utf8") : content;
    const tarBuf = await packSingleFileToTar(abs, buf);
    await this.container.putArchive(tarBuf, { path: dir });
  }

  async mkdir(containerDir: string): Promise<void> {
    const abs = normalizeContainerPath(containerDir);
    const res = await this.exec(`mkdir -p ${shellQuote(abs)}`, { timeoutMs: 10_000 });
    if (res.exitCode !== 0) {
      throw new Error(`mkdir failed for ${abs}: ${res.combined}`);
    }
  }

  async access(containerPath: string): Promise<void> {
    const abs = normalizeContainerPath(containerPath);
    const res = await this.exec(`test -r ${shellQuote(abs)}`, { timeoutMs: 5_000 });
    if (res.exitCode !== 0) {
      throw new Error(`ENOENT or unreadable path in container: ${abs}`);
    }
  }

  async uploadDirectory(localDir: string, containerDir = "/work"): Promise<void> {
    const abs = normalizeContainerPath(containerDir);
    await this.mkdir(abs);
    const tarBuf = await packDirectoryToTar(localDir);
    await this.container.putArchive(tarBuf, { path: abs });

    // Preserve immutable read-only backup of original challenge attachments at /work/.orig
    if (abs === "/work") {
      await this.exec(
        `mkdir -p /work/.orig /work/.logs && chmod -R u+w /work/.orig 2>/dev/null || true; ` +
          `find /work -mindepth 1 -maxdepth 1 ! -name '.orig' ! -name '.logs' ! -name '.sub' -exec cp -a {} /work/.orig/ \\; && ` +
          `chmod -R a-w /work/.orig`,
        { timeoutMs: 20_000 },
      );
    }
  }

  async downloadFile(containerPath: string, localPath: string): Promise<void> {
    const buf = await this.readFile(containerPath);
    mkdirSync(dirname(localPath), { recursive: true });
    writeFileSync(localPath, buf);
  }

  ttyOpen(name: string, command: string): Promise<string> {
    return this.tty.open(name, command);
  }

  ttySend(name: string, input: string, options?: TtySendOptions): Promise<string> {
    return this.tty.send(name, input, options);
  }

  ttyRead(name: string, lines?: number): Promise<string> {
    return this.tty.read(name, lines);
  }

  ttyClose(name: string): Promise<void> {
    return this.tty.close(name);
  }

  async destroy(): Promise<void> {
    if (this.destroyed) return;
    this.destroyed = true;
    try {
      await this.container.remove({ force: true, v: true });
    } catch {
      // Ignore already-removed container errors during cleanup
    }
  }
}

export class DockerSandboxProvider implements SandboxProvider {
  private readonly docker: Docker;

  constructor(private readonly config: SandboxConfig) {
    this.docker = createDockerClient(config);
  }

  async ping(): Promise<{ ok: boolean; detail: string }> {
    try {
      const info = (await this.docker.version()) as { Version?: string; Os?: string; Arch?: string };
      return {
        ok: true,
        detail: `Docker ${info.Version ?? "unknown"} (${info.Os ?? "?"}/${info.Arch ?? "?"}) via ${this.config.backend}`,
      };
    } catch (err) {
      return {
        ok: false,
        detail: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async hasImage(profile: SandboxImageProfile): Promise<boolean> {
    const tag = resolveImageTag(this.config, profile);
    try {
      await this.docker.getImage(tag).inspect();
      return true;
    } catch {
      return false;
    }
  }

  async create(options: SandboxCreateOptions): Promise<SandboxHandle> {
    const sandboxId = createId("sbx");
    const image = resolveImageTag(this.config, options.imageProfile);
    const networkMode = options.networkMode ?? this.config.networkMode;

    const isHeavy =
      options.imageProfile === "ctf-rev-pwn" || options.imageProfile === "ctf-crypto";
    const memoryMb = isHeavy ? this.config.limits.heavyMemoryMb : this.config.limits.memoryMb;

    let dockerNetwork = "none";
    if (networkMode === "online_ctf") {
      dockerNetwork = "bridge";
    } else if (networkMode === "benchmark_bridge") {
      dockerNetwork = options.targetNetworkName || "none";
    }

    // Strict minimal environment: NEVER pass host process.env / LLM API keys!
    const env: string[] = ["TERM=xterm-256color", "LANG=C.UTF-8", "LC_ALL=C.UTF-8"];
    if (options.targetEnv) {
      for (const [k, v] of Object.entries(options.targetEnv)) {
        if (/^(TARGET_|CHALLENGE_)/.test(k)) {
          env.push(`${k}=${v}`);
        }
      }
    }

    const container = await this.docker.createContainer({
      name: `ctf_${sandboxId}`,
      Image: image,
      Cmd: ["sleep", "infinity"],
      WorkingDir: "/work",
      Env: env,
      Labels: {
        "claptheflag.managed": "true",
        "claptheflag.job_id": options.jobId,
        "claptheflag.worker_id": options.workerId,
      },
      platform: this.config.platform,
      HostConfig: {
        Memory: memoryMb * 1024 * 1024,
        NanoCpus: this.config.limits.nanoCpus,
        PidsLimit: this.config.limits.pidsLimit,
        NetworkMode: dockerNetwork,
        CapDrop: ["ALL"],
        CapAdd: ["SYS_PTRACE"],
        SecurityOpt: ["no-new-privileges:true"],
      },
    });

    await container.start();

    return new DockerSandboxHandle(
      sandboxId,
      container,
      options.imageProfile,
      this.config.limits.defaultExecTimeoutMs,
      this.config.limits.maxOutputBytes,
    );
  }
}
