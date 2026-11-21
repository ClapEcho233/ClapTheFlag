import { posix } from "node:path";
import { createId, type SandboxImageProfile } from "@claptheflag/core";
import type {
  ExecOptions,
  ExecResult,
  SandboxCreateOptions,
  SandboxHandle,
  SandboxProvider,
  TtySendOptions,
} from "./types.js";

export type MockExecHandler = (
  command: string,
  files: Map<string, Buffer>,
  options?: ExecOptions,
) => Promise<Partial<ExecResult>> | Partial<ExecResult>;

/**
 * Deterministic in-memory SandboxHandle for zero-Docker unit & integration tests.
 */
export class MockSandboxHandle implements SandboxHandle {
  readonly id: string;
  readonly containerId: string;
  readonly imageProfile: SandboxImageProfile;
  readonly files = new Map<string, Buffer>();
  readonly executedCommands: string[] = [];
  readonly ttySessions = new Map<string, string[]>();
  destroyed = false;

  constructor(
    imageProfile: SandboxImageProfile = "ctf-base",
    private readonly onExec?: MockExecHandler,
  ) {
    this.id = createId("sbx");
    this.containerId = `mock_${this.id}`;
    this.imageProfile = imageProfile;
  }

  private norm(p: string): string {
    return p.startsWith("/") ? posix.normalize(p) : posix.normalize(posix.join("/work", p));
  }

  async exec(command: string, options?: ExecOptions): Promise<ExecResult> {
    this.executedCommands.push(command);
    const custom = this.onExec ? await this.onExec(command, this.files, options) : undefined;
    const stdout = custom?.stdout ?? "";
    const stderr = custom?.stderr ?? "";
    const combined = custom?.combined ?? `${stdout}${stderr}`;
    if (combined && options?.onData) {
      options.onData(Buffer.from(combined, "utf8"));
    }
    return {
      stdout,
      stderr,
      combined,
      exitCode: custom?.exitCode ?? 0,
      timedOut: custom?.timedOut ?? false,
      durationMs: custom?.durationMs ?? 5,
      truncated: custom?.truncated ?? false,
    };
  }

  async readFile(containerPath: string): Promise<Buffer> {
    const abs = this.norm(containerPath);
    const buf = this.files.get(abs);
    if (!buf) {
      throw new Error(`ENOENT: ${abs}`);
    }
    return buf;
  }

  async writeFile(containerPath: string, content: string | Buffer): Promise<void> {
    const abs = this.norm(containerPath);
    this.files.set(abs, typeof content === "string" ? Buffer.from(content, "utf8") : content);
  }

  async mkdir(_containerDir: string): Promise<void> {
    // virtual directory
  }

  async access(containerPath: string): Promise<void> {
    const abs = this.norm(containerPath);
    if (!this.files.has(abs)) {
      throw new Error(`ENOENT: ${abs}`);
    }
  }

  async uploadDirectory(_localDir: string, _containerDir = "/work"): Promise<void> {
    // populated explicitly in tests
  }

  async downloadFile(_containerPath: string, _localPath: string): Promise<void> {
    // no-op
  }

  async ttyOpen(name: string, command: string): Promise<string> {
    const out = `[tty:${name}]\nstarted: ${command}`;
    this.ttySessions.set(name, [out]);
    return out;
  }

  async ttySend(name: string, input: string, _options?: TtySendOptions): Promise<string> {
    const hist = this.ttySessions.get(name);
    if (!hist) throw new Error(`TTY session '${name}' not active`);
    const out = `[tty:${name}]\n> ${input}`;
    hist.push(out);
    return out;
  }

  async ttyRead(name: string): Promise<string> {
    const hist = this.ttySessions.get(name);
    if (!hist) throw new Error(`TTY session '${name}' not active`);
    return hist.join("\n");
  }

  async ttyClose(name: string): Promise<void> {
    this.ttySessions.delete(name);
  }

  async destroy(): Promise<void> {
    this.destroyed = true;
  }
}

export class MockSandboxProvider implements SandboxProvider {
  readonly handles: MockSandboxHandle[] = [];

  constructor(private readonly onExec?: MockExecHandler) {}

  async create(options: SandboxCreateOptions): Promise<SandboxHandle> {
    const h = new MockSandboxHandle(options.imageProfile, this.onExec);
    this.handles.push(h);
    return h;
  }

  async ping(): Promise<{ ok: boolean; detail: string }> {
    return { ok: true, detail: "mock-sandbox" };
  }

  async hasImage(): Promise<boolean> {
    return true;
  }
}
