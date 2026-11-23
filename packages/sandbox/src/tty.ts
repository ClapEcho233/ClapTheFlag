import type { ExecOptions, ExecResult, TtySendOptions } from "./types.js";

export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function sanitizeSessionName(name: string): string {
  const clean = name.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 32);
  if (!clean) {
    throw new Error("Invalid tty session name");
  }
  return `ctf_${clean}`;
}

export class TmuxTtyManager {
  private readonly lastCaptureLines = new Map<string, string[]>();

  constructor(
    private readonly execFn: (cmd: string, opts?: ExecOptions) => Promise<ExecResult>,
  ) {}

  async open(name: string, command: string): Promise<string> {
    const session = sanitizeSessionName(name);
    this.lastCaptureLines.delete(session);
    // Kill stale session with the same name if any, then spawn detached tmux pane
    // with remain-on-exit enabled so fast-exiting commands preserve their output for inspection.
    const cmd = [
      `tmux kill-session -t ${shellQuote(session)} 2>/dev/null || true`,
      `tmux new-session -d -s ${shellQuote(session)} -x 160 -y 48 -c /work ${shellQuote(command)}`,
      `tmux set-option -t ${shellQuote(session)} remain-on-exit on 2>/dev/null || true`,
      `sleep 0.35`,
      `tmux capture-pane -p -J -t ${shellQuote(session)} -S -60`,
    ].join(" && ");

    const res = await this.execFn(cmd, { timeoutMs: 15_000 });
    if (res.exitCode !== 0 && !res.stdout) {
      throw new Error(`Failed to open tty session '${name}': ${res.combined.trim()}`);
    }
    return this.formatCapture(name, session, res.stdout, false);
  }

  async send(name: string, input: string, options?: TtySendOptions): Promise<string> {
    const session = sanitizeSessionName(name);
    const waitSec = Math.min(Math.max((options?.waitMs ?? 450) / 1000, 0.1), 10);
    const lines = Math.min(Math.max(options?.lines ?? 60, 10), 400);

    const steps: string[] = [
      `tmux has-session -t ${shellQuote(session)}`,
    ];

    if (options?.specialKey) {
      steps.push(`tmux send-keys -t ${shellQuote(session)} ${shellQuote(options.specialKey)}`);
    } else {
      if (input.length > 0) {
        steps.push(`tmux send-keys -t ${shellQuote(session)} -l -- ${shellQuote(input)}`);
      }
      if (options?.pressEnter !== false) {
        steps.push(`tmux send-keys -t ${shellQuote(session)} Enter`);
      }
    }

    steps.push(`sleep ${waitSec.toFixed(2)}`);
    steps.push(`tmux capture-pane -p -J -t ${shellQuote(session)} -S -${lines}`);

    const res = await this.execFn(steps.join(" && "), { timeoutMs: Math.ceil(waitSec * 1000) + 10_000 });
    if (res.exitCode !== 0 && !res.stdout) {
      throw new Error(`TTY session '${name}' send failed (closed or missing): ${res.combined.trim()}`);
    }
    return this.formatCapture(name, session, res.stdout, true);
  }

  async read(name: string, lines = 60): Promise<string> {
    const session = sanitizeSessionName(name);
    const clamped = Math.min(Math.max(lines, 10), 400);
    const cmd = `tmux has-session -t ${shellQuote(session)} && tmux capture-pane -p -J -t ${shellQuote(session)} -S -${clamped}`;
    const res = await this.execFn(cmd, { timeoutMs: 10_000 });
    if (res.exitCode !== 0) {
      throw new Error(`TTY session '${name}' not active: ${res.combined.trim()}`);
    }
    return this.formatCapture(name, session, res.stdout, false);
  }

  async close(name: string): Promise<void> {
    const session = sanitizeSessionName(name);
    this.lastCaptureLines.delete(session);
    await this.execFn(`tmux kill-session -t ${shellQuote(session)} 2>/dev/null || true`, {
      timeoutMs: 10_000,
    });
  }

  private formatCapture(name: string, session: string, raw: string, allowDiff: boolean): string {
    const trimmed = raw.replace(/\s+$/g, "");
    const curLines = trimmed.split("\n");
    const prevLines = this.lastCaptureLines.get(session);
    this.lastCaptureLines.set(session, curLines);

    let body = trimmed;
    let headerSuffix = "";
    if (allowDiff && prevLines && prevLines.length >= 12 && curLines.length >= 12) {
      let commonPrefix = 0;
      const minLen = Math.min(prevLines.length, curLines.length);
      while (commonPrefix < minLen && prevLines[commonPrefix] === curLines[commonPrefix]) {
        commonPrefix += 1;
      }
      if (commonPrefix >= Math.floor(curLines.length * 0.65) && commonPrefix >= 8) {
        const keepFrom = Math.max(0, commonPrefix - 6);
        body = curLines.slice(keepFrom).join("\n");
        headerSuffix = ` (diff: skipped ${keepFrom} unchanged leading lines)`;
      }
    }

    const maxChars = 12_000;
    if (body.length <= maxChars) {
      return `[tty:${name}${headerSuffix}]\n${body}`;
    }
    return `[tty:${name}${headerSuffix} (truncated to last ${maxChars} chars)]\n${body.slice(-maxChars)}`;
  }
}
