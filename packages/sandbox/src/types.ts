import type { NetworkMode, SandboxImageProfile } from "@claptheflag/core";

export interface ExecOptions {
  cwd?: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  signal?: AbortSignal;
  onData?: (chunk: Buffer) => void;
  env?: Record<string, string>;
}

export interface ExecResult {
  stdout: string;
  stderr: string;
  combined: string;
  exitCode: number | null;
  timedOut: boolean;
  durationMs: number;
  truncated: boolean;
}

export interface TtySendOptions {
  pressEnter?: boolean;
  waitMs?: number;
  specialKey?:
    | "C-c"
    | "C-d"
    | "C-z"
    | "Escape"
    | "Enter"
    | "Tab"
    | "Up"
    | "Down"
    | "Left"
    | "Right"
    | "Space"
    | "BSpace"
    | "PageUp"
    | "PageDown";
  lines?: number;
}

export interface SandboxCreateOptions {
  jobId: string;
  workerId: string;
  imageProfile: SandboxImageProfile;
  networkMode?: NetworkMode;
  targetNetworkName?: string;
  targetEnv?: Record<string, string>;
}

export interface SandboxHandle {
  readonly id: string;
  readonly containerId: string;
  readonly imageProfile: SandboxImageProfile;
  exec(command: string, options?: ExecOptions): Promise<ExecResult>;
  readFile(containerPath: string): Promise<Buffer>;
  writeFile(containerPath: string, content: string | Buffer): Promise<void>;
  mkdir(containerDir: string): Promise<void>;
  access(containerPath: string): Promise<void>;
  uploadDirectory(localDir: string, containerDir?: string): Promise<void>;
  downloadFile(containerPath: string, localPath: string): Promise<void>;
  ttyOpen(name: string, command: string): Promise<string>;
  ttySend(name: string, input: string, options?: TtySendOptions): Promise<string>;
  ttyRead(name: string, lines?: number): Promise<string>;
  ttyClose(name: string): Promise<void>;
  destroy(): Promise<void>;
}

export interface SandboxProvider {
  create(options: SandboxCreateOptions): Promise<SandboxHandle>;
  ping(): Promise<{ ok: boolean; detail: string }>;
  hasImage(profile: SandboxImageProfile): Promise<boolean>;
  close?(): Promise<void> | void;
}

/**
 * Mutable delegating wrapper around `SandboxHandle` so hot-swapping to a specialized
 * layered image (`ctf-web` / `ctf-rev-pwn` / `ctf-crypto`) transparently updates all
 * bound tools (`bash`, `read`, `write`, `tty_*`, `ghidra_decompile`, `browser_eval`, sub-agents)
 * without restarting the active AgentSession.
 */
export class SwappableSandboxHandle implements SandboxHandle {
  constructor(private inner: SandboxHandle) {}

  get id(): string {
    return this.inner.id;
  }

  get containerId(): string {
    return this.inner.containerId;
  }

  get imageProfile(): SandboxImageProfile {
    return this.inner.imageProfile;
  }

  get current(): SandboxHandle {
    return this.inner;
  }

  swap(next: SandboxHandle): SandboxHandle {
    const prev = this.inner;
    this.inner = next;
    return prev;
  }

  exec(command: string, options?: ExecOptions): Promise<ExecResult> {
    return this.inner.exec(command, options);
  }

  readFile(containerPath: string): Promise<Buffer> {
    return this.inner.readFile(containerPath);
  }

  writeFile(containerPath: string, content: string | Buffer): Promise<void> {
    return this.inner.writeFile(containerPath, content);
  }

  mkdir(containerDir: string): Promise<void> {
    return this.inner.mkdir(containerDir);
  }

  access(containerPath: string): Promise<void> {
    return this.inner.access(containerPath);
  }

  uploadDirectory(localDir: string, containerDir?: string): Promise<void> {
    return this.inner.uploadDirectory(localDir, containerDir);
  }

  downloadFile(containerPath: string, localPath: string): Promise<void> {
    return this.inner.downloadFile(containerPath, localPath);
  }

  ttyOpen(name: string, command: string): Promise<string> {
    return this.inner.ttyOpen(name, command);
  }

  ttySend(name: string, input: string, options?: TtySendOptions): Promise<string> {
    return this.inner.ttySend(name, input, options);
  }

  ttyRead(name: string, lines?: number): Promise<string> {
    return this.inner.ttyRead(name, lines);
  }

  ttyClose(name: string): Promise<void> {
    return this.inner.ttyClose(name);
  }

  destroy(): Promise<void> {
    return this.inner.destroy();
  }
}
