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
  specialKey?: "C-c" | "C-d" | "C-z" | "Escape" | "Enter" | "Tab";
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
}
