import { posix } from "node:path";
import {
  createBashToolDefinition,
  createEditToolDefinition,
  createReadToolDefinition,
  createWriteToolDefinition,
  type BashOperations,
  type EditOperations,
  type ReadOperations,
  type ToolDefinition,
  type WriteOperations,
} from "@earendil-works/pi-coding-agent";
import type { SandboxHandle } from "@claptheflag/sandbox";

export interface SandboxBridgeOptions {
  maxTimeoutSec?: number;
  defaultTimeoutSec?: number;
  maxOutputBytes?: number;
}

function assertNotOrigBackup(containerPath: string): void {
  const norm = containerPath.startsWith("/")
    ? posix.normalize(containerPath)
    : posix.normalize(posix.join("/work", containerPath));
  if (norm === "/work/.orig" || norm.startsWith("/work/.orig/")) {
    throw new Error("Blocked: /work/.orig is an immutable read-only backup of original challenge files.");
  }
}

export function createSandboxOperations(
  sandbox: SandboxHandle,
  options: SandboxBridgeOptions = {},
): {
  bash: BashOperations;
  read: ReadOperations;
  write: WriteOperations;
  edit: EditOperations;
} {
  const defaultTimeoutSec = options.defaultTimeoutSec ?? 60;
  const maxTimeoutSec = Math.max(options.maxTimeoutSec ?? 120, defaultTimeoutSec);
  const maxOutputBytes = options.maxOutputBytes ?? 16_384;

  const bash: BashOperations = {
    async exec(command, cwd, execOpts) {
      const clampedSec = Math.min(Math.max(execOpts.timeout ?? defaultTimeoutSec, 1), maxTimeoutSec);
      const res = await sandbox.exec(command, {
        cwd: cwd || "/work",
        timeoutMs: clampedSec * 1000,
        maxOutputBytes,
        signal: execOpts.signal,
        onData: execOpts.onData,
        // Intentionally ignore execOpts.env so host API keys / secrets NEVER cross into container
      });
      if (res.timedOut) {
        execOpts.onData(
          Buffer.from(
            `\n[TIMEOUT after ${clampedSec}s. For interactive tools like gdb/nc use tty_open; for long scripts run with bounds.]\n`,
            "utf8",
          ),
        );
        return { exitCode: 124 };
      }
      return { exitCode: res.exitCode };
    },
  };

  const read: ReadOperations = {
    readFile: (absPath) => sandbox.readFile(absPath),
    access: (absPath) => sandbox.access(absPath),
  };

  const write: WriteOperations = {
    async writeFile(absPath, content) {
      assertNotOrigBackup(absPath);
      await sandbox.writeFile(absPath, content);
    },
    async mkdir(dir) {
      assertNotOrigBackup(dir);
      await sandbox.mkdir(dir);
    },
  };

  const edit: EditOperations = {
    readFile: (absPath) => sandbox.readFile(absPath),
    async writeFile(absPath, content) {
      assertNotOrigBackup(absPath);
      await sandbox.writeFile(absPath, content);
    },
    access: (absPath) => sandbox.access(absPath),
  };

  return { bash, read, write, edit };
}

/**
 * Replaces Pi's built-in host tools with Docker-routed equivalents.
 * Pass together with `noTools: "builtin"` in `createAgentSession()`.
 */
export function createSandboxTools(
  sandbox: SandboxHandle,
  options: SandboxBridgeOptions = {},
): ToolDefinition[] {
  const ops = createSandboxOperations(sandbox, options);
  return [
    createBashToolDefinition("/work", {
      operations: ops.bash,
      exposeSessionEnvironment: false,
    }),
    createReadToolDefinition("/work", {
      operations: ops.read,
    }),
    createWriteToolDefinition("/work", {
      operations: ops.write,
    }),
    createEditToolDefinition("/work", {
      operations: ops.edit,
    }),
  ] as unknown as ToolDefinition[];
}
