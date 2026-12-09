import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, posix } from "node:path";
import { PassThrough, type Readable } from "node:stream";
import { gzipSync } from "node:zlib";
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
import { closeDockerClient, createDockerClient } from "./docker-client.js";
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

/**
 * Bounded head+tail byte accumulator so massive container outputs never OOM the host
 * and preserve BOTH initial headers/banners AND trailing tracebacks/flags.
 */
export class HeadTailBuffer {
  private readonly headBudget: number;
  private readonly tailBudget: number;
  private readonly headChunks: Buffer[] = [];
  private headBytes = 0;
  private tailChunks: Buffer[] = [];
  private tailBytes = 0;
  private totalBytes = 0;
  private overflowed = false;

  constructor(readonly maxBytes: number) {
    const safeMax = Math.max(256, maxBytes);
    this.headBudget = Math.floor(safeMax * 0.4);
    this.tailBudget = safeMax - this.headBudget;
  }

  append(chunk: Buffer): { liveHeadChunk?: Buffer } {
    if (chunk.length === 0) return {};
    this.totalBytes += chunk.length;

    let offset = 0;
    let liveHeadChunk: Buffer | undefined;

    if (this.headBytes < this.headBudget) {
      const take = Math.min(chunk.length, this.headBudget - this.headBytes);
      const headSlice = chunk.subarray(0, take);
      this.headChunks.push(headSlice);
      this.headBytes += take;
      liveHeadChunk = headSlice;
      offset = take;
    }

    if (offset < chunk.length) {
      const rem = chunk.subarray(offset);
      if (rem.length >= this.tailBudget) {
        this.overflowed = true;
        this.tailChunks = [rem.subarray(rem.length - this.tailBudget)];
        this.tailBytes = this.tailBudget;
      } else {
        this.tailChunks.push(rem);
        this.tailBytes += rem.length;
        while (this.tailBytes > this.tailBudget && this.tailChunks.length > 0) {
          this.overflowed = true;
          const excess = this.tailBytes - this.tailBudget;
          const first = this.tailChunks[0]!;
          if (first.length <= excess) {
            this.tailChunks.shift();
            this.tailBytes -= first.length;
          } else {
            this.tailChunks[0] = first.subarray(excess);
            this.tailBytes -= excess;
          }
        }
      }
    }

    return { liveHeadChunk };
  }

  get truncated(): boolean {
    return this.overflowed || this.totalBytes > this.maxBytes;
  }

  get bytesReceived(): number {
    return this.totalBytes;
  }

  getHead(): Buffer {
    return this.headChunks.length > 0 ? Buffer.concat(this.headChunks) : Buffer.alloc(0);
  }

  getTail(): Buffer {
    return this.tailChunks.length > 0 ? Buffer.concat(this.tailChunks) : Buffer.alloc(0);
  }

  /**
   * Returns the tail segment (prefixed with a concise truncation marker if overflowed)
   * suitable for flushing after live head emission.
   */
  getFinalTailBuffer(): Buffer {
    const tail = this.getTail();
    if (!this.truncated) {
      return tail;
    }
    const omitted = Math.max(0, this.totalBytes - this.headBytes - tail.length);
    const marker = Buffer.from(
      `\n... [TRUNCATED: omitted ${omitted} bytes (${this.totalBytes}B total > ${this.maxBytes}B cap). Re-run with grep/head/tail or redirect to /work/.logs/out.txt] ...\n`,
      "utf8",
    );
    return Buffer.concat([marker, tail]);
  }

  toString(): string {
    const head = this.getHead();
    const tail = this.getFinalTailBuffer();
    if (head.length === 0) return tail.toString("utf8");
    if (tail.length === 0) return head.toString("utf8");
    return Buffer.concat([head, tail]).toString("utf8");
  }
}

/**
 * Caps excessive line counts (e.g. 5000 tiny 2-byte lines inside a 16KB buffer) so
 * downstream Pi tool wrappers never trigger host temp-file spillovers.
 */
function capLinesHeadTail(buf: Buffer, maxLines = 1200): { buffer: Buffer; truncated: boolean } {
  let newlineCount = 0;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0x0a) newlineCount += 1;
  }
  if (newlineCount <= maxLines) {
    return { buffer: buf, truncated: false };
  }
  const text = buf.toString("utf8");
  const lines = text.split("\n");
  const headCount = Math.floor(maxLines * 0.4);
  const tailCount = maxLines - headCount;
  const omitted = Math.max(0, lines.length - headCount - tailCount);
  const compact = [
    ...lines.slice(0, headCount),
    `... [TRUNCATED: omitted ${omitted} lines (${lines.length} total > ${maxLines} line cap)] ...`,
    ...lines.slice(lines.length - tailCount),
  ].join("\n");
  return { buffer: Buffer.from(compact, "utf8"), truncated: true };
}

function expandHomePath(p: string): string {
  return p.startsWith("~/") ? join(homedir(), p.slice(2)) : p;
}

function runSshCommand(
  ssh: SandboxConfig["remoteSsh"],
  remoteCmd: string,
  stdinBuf?: Buffer,
  timeoutMs = 120_000,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const args: string[] = [
      "-p",
      String(ssh.port || 22),
      "-o",
      "BatchMode=yes",
      "-o",
      "ConnectTimeout=15",
      "-o",
      "ServerAliveInterval=20",
      "-o",
      "ServerAliveCountMax=3",
    ];
    if (ssh.privateKeyPath) {
      args.push("-i", expandHomePath(ssh.privateKeyPath));
    }
    args.push(`${ssh.username}@${ssh.host}`, remoteCmd);

    const proc = spawn("ssh", args, { stdio: ["pipe", "pipe", "pipe"] });
    let stderr = "";
    let settled = false;
    const done = (err?: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve();
    };
    const timer = setTimeout(() => {
      try {
        proc.kill("SIGKILL");
      } catch {
        // ignore
      }
      done(new Error(`SSH cache command timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    timer.unref?.();

    proc.stderr?.on("data", (d: Buffer) => {
      if (stderr.length < 2000) stderr += d.toString("utf8");
    });
    proc.stdin?.on("error", () => {});
    proc.on("error", (err) => done(err));
    proc.on("close", (code) => {
      if (code === 0) done();
      else done(new Error(`SSH exited with code ${code}: ${stderr.trim().slice(0, 300)}`));
    });
    if (stdinBuf) {
      proc.stdin?.end(stdinBuf);
    } else {
      proc.stdin?.end();
    }
  });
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
    private readonly remoteSsh?: SandboxConfig["remoteSsh"],
    private readonly remoteAttachCache?: Map<string, Promise<string>>,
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
    const timeoutSec = Math.max(1, Math.ceil(timeoutMs / 1000));
    const maxBytes = options?.maxOutputBytes ?? this.defaultMaxOutputBytes;
    const cwd = options?.cwd ? normalizeContainerPath(options.cwd) : "/work";

    const envList: string[] = [];
    if (options?.env) {
      for (const [k, v] of Object.entries(options.env)) {
        envList.push(`${k}=${v}`);
      }
    }

    // Enforce container-side process-group timeout (-k 3 sends SIGKILL 3s after SIGTERM)
    // and track PGID in a tiny /tmp file so host AbortSignal / safety timeout can SIGKILL
    // the entire container process group cleanly without leaking orphan zombies.
    const execTag = randomBytes(6).toString("hex");
    const pidFile = `/tmp/.ctf_pgid_${execTag}`;
    const exec = await this.container.exec({
      Cmd: [
        "bash",
        "-c",
        'printf "%s" "$$" > "$1"; exec timeout -k 3 "$2" bash -lc "$3"',
        "_",
        pidFile,
        String(timeoutSec),
        command,
      ],
      WorkingDir: cwd,
      AttachStdout: true,
      AttachStderr: true,
      Tty: false,
      Env: envList.length > 0 ? envList : undefined,
    });

    const stream = await exec.start({ hijack: true, stdin: false });

    const stdoutBuf = new HeadTailBuffer(maxBytes);
    const stderrBuf = new HeadTailBuffer(maxBytes);
    const combinedBuf = new HeadTailBuffer(maxBytes);
    let timedOut = false;
    let hostInterrupted = false;

    const killContainerProcessGroup = () => {
      if (this.destroyed) return;
      void this.container
        .exec({
          Cmd: [
            "bash",
            "-c",
            'p=$(cat "$1" 2>/dev/null); [ -n "$p" ] && kill -KILL -"$p" "$p" 2>/dev/null || true; rm -f "$1"',
            "_",
            pidFile,
          ],
          AttachStdout: false,
          AttachStderr: false,
          Tty: false,
        })
        .then((e) => e.start({ Detach: true }))
        .catch(() => {});
    };

    const stdoutSink = new PassThrough();
    const stderrSink = new PassThrough();
    stdoutSink.on("error", () => {});
    stderrSink.on("error", () => {});

    stdoutSink.on("data", (chunk: Buffer) => {
      stdoutBuf.append(chunk);
      combinedBuf.append(chunk);
    });
    stderrSink.on("data", (chunk: Buffer) => {
      stderrBuf.append(chunk);
      combinedBuf.append(chunk);
    });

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
        hostInterrupted = true;
        killContainerProcessGroup();
        finish();
      };

      // Host safety timer sits 5s past container-side `timeout -k 3` so GNU timeout
      // can SIGTERM/SIGKILL the process group and flush final output cleanly first.
      const hostSafetyMs = timeoutSec * 1000 + 5_000;
      const timer = setTimeout(() => {
        timedOut = true;
        hostInterrupted = true;
        killContainerProcessGroup();
        finish();
      }, hostSafetyMs);
      timer.unref?.();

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
      let inspectTimer: NodeJS.Timeout | undefined;
      try {
        const inspectPromise = exec.inspect().catch(() => null);
        const inspect = await Promise.race([
          inspectPromise,
          new Promise<null>((r) => {
            inspectTimer = setTimeout(() => r(null), 10_000);
            inspectTimer.unref?.();
          }),
        ]);
        exitCode = inspect && typeof inspect.ExitCode === "number" ? inspect.ExitCode : null;
      } catch {
        exitCode = null;
      } finally {
        if (inspectTimer) clearTimeout(inspectTimer);
      }
      const elapsedMs = Date.now() - start;
      if ((exitCode === 124 || exitCode === 137) && elapsedMs >= timeoutSec * 1000 - 500) {
        timedOut = true;
      }
    }

    const stdout = stdoutBuf.toString();
    const stderr = stderrBuf.toString();
    let combinedStr = combinedBuf.toString();
    if (!timedOut && !hostInterrupted && !this.destroyed && exitCode === 137) {
      combinedStr +=
        "\n[PROCESS KILLED (SIGKILL / exit 137) — likely hit container memory limit (OOM). Reduce memory footprint, batch size, or search space.]\n";
    }
    const combinedRaw = Buffer.from(combinedStr, "utf8");
    const maxLines = maxBytes >= 64 * 1024 ? 3500 : 1200;
    const capped = capLinesHeadTail(combinedRaw, maxLines);
    const combined = capped.buffer.toString("utf8");
    const truncated = combinedBuf.truncated || capped.truncated;

    // Emit bounded head+tail output to onData AFTER enforcing byte & line caps so
    // downstream callers receive clean bounded buffers.
    if (options?.onData && capped.buffer.length > 0) {
      options.onData(capped.buffer);
    }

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
    try {
      const stream = (await this.container.getArchive({ path: abs })) as unknown as Readable;
      return await extractSingleFileFromTar(stream);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      // Docker getArchive returns a tar symlink entry (not regular file) when `abs` is a symlink;
      // dereference via `readlink -f` and retry on the real target file cleanly.
      if (/no regular file/i.test(msg)) {
        const resolved = await this.exec(`readlink -f -- ${shellQuote(abs)}`, { timeoutMs: 5_000, maxOutputBytes: 2048 });
        const realPath = resolved.stdout.trim();
        if (resolved.exitCode === 0 && realPath && realPath !== abs) {
          const stream2 = (await this.container.getArchive({ path: realPath })) as unknown as Readable;
          return extractSingleFileFromTar(stream2);
        }
      }
      throw err;
    }
  }

  async writeFile(containerPath: string, content: string | Buffer): Promise<void> {
    const abs = normalizeContainerPath(containerPath);
    const dir = posix.dirname(abs);
    if (dir !== "/work" && dir !== "/tmp" && dir !== "/") {
      await this.mkdir(dir);
    }
    const buf = typeof content === "string" ? Buffer.from(content, "utf8") : content;
    // Preserve executable bit automatically for shebang scripts without extra SSH roundtrips
    const mode = buf.length >= 2 && buf[0] === 0x23 && buf[1] === 0x21 ? 0o755 : 0o644;
    const tarBuf = await packSingleFileToTar(abs, buf, mode);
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
    // Docker Engine putArchive auto-detects gzip streams; fast level-1 gzip cuts multi-MB upload latency 2-4x over SSH!
    const payload = tarBuf.length >= 64 * 1024 ? gzipSync(tarBuf, { level: 1 }) : tarBuf;

    // On remote_ssh, content-cache multi-hundred-KB attachment tarballs on the remote host ONCE
    // so parallel Swarm Racers & upgrade_sandbox unpack locally in ~0.3s instead of congesting
    // the single multiplexed SshDockerAgent TCP tunnel with redundant multi-MB putArchive streams!
    let uploadedViaRemoteCache = false;
    if (
      this.remoteSsh?.host &&
      this.remoteSsh?.username &&
      this.remoteAttachCache &&
      payload.length >= 128 * 1024
    ) {
      const hash = createHash("sha256").update(payload).digest("hex").slice(0, 16);
      const remoteCachePath = `/tmp/claptheflag-attach-cache/${hash}.tar.gz`;
      try {
        let stagePromise = this.remoteAttachCache.get(hash);
        if (!stagePromise) {
          stagePromise = (async () => {
            // Check remote cache first (0-byte hit across restarts/reruns!)
            try {
              await runSshCommand(
                this.remoteSsh!,
                `test -s '${remoteCachePath}'`,
                undefined,
                15_000,
              );
              return remoteCachePath;
            } catch {
              // Cache miss: upload once atomically
            }
            const tmpPath = `${remoteCachePath}.${process.pid}.${Date.now()}.tmp`;
            await runSshCommand(
              this.remoteSsh!,
              `mkdir -p /tmp/claptheflag-attach-cache && cat > '${tmpPath}' && mv -f '${tmpPath}' '${remoteCachePath}'`,
              payload,
              150_000,
            );
            return remoteCachePath;
          })();
          this.remoteAttachCache.set(hash, stagePromise);
          stagePromise.catch(() => {
            if (this.remoteAttachCache?.get(hash) === stagePromise) {
              this.remoteAttachCache?.delete(hash);
            }
          });
        }
        const cachedPath = await stagePromise;
        // Unpack locally on remote host directly into container (0 SSH bytes transferred!)
        await runSshCommand(
          this.remoteSsh,
          `docker exec -i '${this.containerId}' tar --no-same-owner -C ${shellQuote(abs)} -xzf - < '${cachedPath}'`,
          undefined,
          45_000,
        );
        uploadedViaRemoteCache = true;
      } catch {
        // Graceful fallback to standard putArchive below
        uploadedViaRemoteCache = false;
      }
    }

    if (!uploadedViaRemoteCache) {
      await this.container.putArchive(payload, { path: abs });
    }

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
      const rmPromise = this.container.remove({ force: true, v: true });
      rmPromise.catch(() => {});
      await Promise.race([
        rmPromise,
        new Promise<void>((r) => {
          const t = setTimeout(r, 20_000);
          t.unref?.();
        }),
      ]);
    } catch {
      // Ignore already-removed container errors during cleanup
    }
  }
}

export class DockerSandboxProvider implements SandboxProvider {
  private readonly docker: Docker;
  private readonly remoteAttachCache = new Map<string, Promise<string>>();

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
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        await this.docker.getImage(tag).inspect();
        return true;
      } catch (err) {
        const statusCode = (err as { statusCode?: number })?.statusCode;
        const msg = err instanceof Error ? err.message : String(err);
        // Definitive 404 / No such image — do not retry
        if (statusCode === 404 || /no such image/i.test(msg)) {
          return false;
        }
        // Transient SSH/network blip — retry before reporting unavailable
        if (attempt < 2) {
          await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
          continue;
        }
        return false;
      }
    }
    return false;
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
    // Include runtime hygiene defaults so Python/pwntools never lose stdout on timeout,
    // GDB never hangs on offline debuginfod, Sage stays out of /work, and OpenBLAS/OMP
    // respect the container's vCPU quota without tripping pidsLimit=256.
    const cpuQuota = String(Math.max(1, Math.round(this.config.limits.nanoCpus / 1_000_000_000)));
    const ghidraMaxMemMb = Math.min(1536, Math.max(512, Math.floor(memoryMb * 0.4)));
    const env: string[] = [
      "TERM=xterm-256color",
      "LANG=C.UTF-8",
      "LC_ALL=C.UTF-8",
      "PYTHONUNBUFFERED=1",
      "PWNLIB_NOTERM=1",
      "DEBUGINFOD_URLS=",
      "DOT_SAGE=/tmp/.sage",
      `MAXMEM=${ghidraMaxMemMb}M`,
      `OMP_NUM_THREADS=${cpuQuota}`,
      `OPENBLAS_NUM_THREADS=${cpuQuota}`,
      `MKL_NUM_THREADS=${cpuQuota}`,
      `NUMEXPR_NUM_THREADS=${cpuQuota}`,
    ];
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

    const handle = new DockerSandboxHandle(
      sandboxId,
      container,
      options.imageProfile,
      this.config.limits.defaultExecTimeoutMs,
      this.config.limits.maxOutputBytes,
      this.config.backend === "remote_ssh" ? this.config.remoteSsh : undefined,
      this.config.backend === "remote_ssh" ? this.remoteAttachCache : undefined,
    );

    // Install an extraction-safe `/usr/local/bin/tar` wrapper v2 (if not already baked into the image)
    // so `tar xzf` / `tar -xzf` inside cap-dropped root containers never fails with exit 2 (`Cannot change ownership`).
    try {
      const tarWrapper = [
        "#!/bin/sh",
        "# ctf-tar-wrapper-v2",
        "REAL_TAR=/usr/bin/tar",
        "[ -x \"$REAL_TAR\" ] || REAL_TAR=/bin/tar",
        "is_extract=0; other_mode=0; explicit_owner=0; old_cluster=0; skip_next=0",
        "case \"${1-}\" in",
        "  ''|-*) ;;",
        "  *)",
        "    case \"$1\" in",
        "      *[!A-Za-z0-9]*) ;;",
        "      *)",
        "        s=\"$1\"",
        "        while [ -n \"$s\" ]; do",
        "          c=${s%\"${s#?}\"}; s=${s#?}",
        "          case \"$c\" in",
        "            x) is_extract=1; old_cluster=1 ;;",
        "            c|t|r|u|d|A) other_mode=1 ;;",
        "            o) explicit_owner=1 ;;",
        "          esac",
        "        done",
        "        ;;",
        "    esac",
        "    ;;",
        "esac",
        "for arg in \"$@\"; do",
        "  if [ \"$skip_next\" -eq 1 ]; then skip_next=0; continue; fi",
        "  case \"$arg\" in",
        "    --) break ;;",
        "    --same-owner|--no-same-owner) explicit_owner=1 ;;",
        "    --extract|--get) is_extract=1 ;;",
        "    --create|--list|--append|--update|--diff|--compare|--concatenate|--catenate|--delete) other_mode=1 ;;",
        "    --file|--directory|--files-from|--exclude-from|--use-compress-program|--blocking-factor|--tape-length|--label|--newer|--listed-incremental|--starting-file|--checkpoint-action) skip_next=1 ;;",
        "    --*) ;;",
        "    -?*)",
        "      s=${arg#-}",
        "      while [ -n \"$s\" ]; do",
        "        c=${s%\"${s#?}\"}; s=${s#?}",
        "        case \"$c\" in",
        "          x) is_extract=1 ;;",
        "          c|t|r|u|d|A) other_mode=1 ;;",
        "          o) explicit_owner=1 ;;",
        "          f|C|T|X|I|b|L|V|N|g|K)",
        "            if [ -z \"$s\" ]; then skip_next=1; fi",
        "            break",
        "            ;;",
        "        esac",
        "      done",
        "      ;;",
        "  esac",
        "done",
        "if [ \"$is_extract\" -eq 1 ] && [ \"$other_mode\" -eq 0 ] && [ \"$explicit_owner\" -eq 0 ]; then",
        "  if [ \"$old_cluster\" -eq 1 ]; then first=\"$1\"; shift; exec \"$REAL_TAR\" \"o${first}\" \"$@\"; fi",
        "  exec \"$REAL_TAR\" --no-same-owner \"$@\"",
        "fi",
        "exec \"$REAL_TAR\" \"$@\"",
        "",
      ].join("\n");
      const checkRes = await handle.exec(
        "grep -q 'ctf-tar-wrapper-v2' /usr/local/bin/tar 2>/dev/null && [ -x /usr/local/bin/tar ] && echo 1 || echo 0",
        {
          timeoutMs: 3_000,
          maxOutputBytes: 32,
        },
      );
      if (checkRes.stdout.trim() !== "1") {
        await handle.writeFile("/usr/local/bin/tar", tarWrapper);
        await handle.exec("chmod 755 /usr/local/bin/tar", { timeoutMs: 3_000, maxOutputBytes: 64 });
      }
    } catch {
      // Non-fatal
    }

    return handle;
  }

  close(): void {
    this.remoteAttachCache.clear();
    closeDockerClient(this.docker);
  }
}
