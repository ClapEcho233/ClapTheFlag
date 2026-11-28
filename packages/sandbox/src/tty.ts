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
    const isGdb = /^\s*(?:timeout\s+\S+\s+)?gdb\b/.test(command);
    const initSleepSec = isGdb ? "1.20" : "0.45";
    // Disable GDB pagination & confirmation prompts automatically so long backtraces/disasm never stall on "--Type <RET>--"
    let launchCmd = command;
    if (isGdb && !/set\s+pagination\s+off/.test(command)) {
      launchCmd = command.replace(
        /^(\s*(?:timeout\s+\S+\s+)?gdb\b)/,
        `$1 -ex 'set pagination off' -ex 'set confirm off'`,
      );
    }
    // Set remain-on-exit atomically via `; set-option` chained inside the single tmux invocation
    // and run via `bash -lc` so shell syntax (pipes, redirects, PATH) works reliably.
    const wrappedShellCmd = `bash -lc ${shellQuote(launchCmd)}`;
    const cmd = [
      `tmux kill-session -t ${shellQuote(session)} 2>/dev/null || true`,
      `tmux new-session -d -s ${shellQuote(session)} -x 160 -y 48 -c /work ${shellQuote(wrappedShellCmd)} \\; set-option -t ${shellQuote(session)} remain-on-exit on`,
      `sleep ${initSleepSec}`,
      `printf '__CTF_PANE_META__=%s\\n' "$(tmux display-message -p -t ${shellQuote(session)} '#{pane_dead}:#{pane_dead_status}' 2>/dev/null || echo '0:0')"`,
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

    // Check pane liveness first so we never silently type into an exited gdb/nc session
    const sendParts: string[] = [];
    if (options?.specialKey) {
      sendParts.push(`tmux send-keys -t ${shellQuote(session)} ${shellQuote(options.specialKey)}`);
    } else {
      if (input.length > 0) {
        sendParts.push(`tmux send-keys -t ${shellQuote(session)} -l -- ${shellQuote(input)}`);
      }
      if (options?.pressEnter !== false) {
        sendParts.push(`tmux send-keys -t ${shellQuote(session)} Enter`);
      }
    }
    const sendChain = sendParts.length > 0 ? `${sendParts.join(" && ")} && sleep ${waitSec.toFixed(2)}` : `sleep ${waitSec.toFixed(2)}`;

    const cmd = [
      `tmux has-session -t ${shellQuote(session)}`,
      `DEAD="$(tmux display-message -p -t ${shellQuote(session)} '#{pane_dead}:#{pane_dead_status}' 2>/dev/null || echo '0:0')"`,
      `if [ "\${DEAD%%:*}" != "1" ]; then ${sendChain}; DEAD="$(tmux display-message -p -t ${shellQuote(session)} '#{pane_dead}:#{pane_dead_status}' 2>/dev/null || echo '0:0')"; fi`,
      `printf '__CTF_PANE_META__=%s\\n' "$DEAD"`,
      `tmux capture-pane -p -J -t ${shellQuote(session)} -S -${lines}`,
    ].join(" && ");

    const res = await this.execFn(cmd, { timeoutMs: Math.ceil(waitSec * 1000) + 10_000 });
    if (res.exitCode !== 0 && !res.stdout) {
      throw new Error(`TTY session '${name}' send failed (closed or missing): ${res.combined.trim()}`);
    }
    return this.formatCapture(name, session, res.stdout, true);
  }

  async read(name: string, lines = 60): Promise<string> {
    const session = sanitizeSessionName(name);
    const clamped = Math.min(Math.max(lines, 10), 400);
    const cmd = [
      `tmux has-session -t ${shellQuote(session)}`,
      `printf '__CTF_PANE_META__=%s\\n' "$(tmux display-message -p -t ${shellQuote(session)} '#{pane_dead}:#{pane_dead_status}' 2>/dev/null || echo '0:0')"`,
      `tmux capture-pane -p -J -t ${shellQuote(session)} -S -${clamped}`,
    ].join(" && ");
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
    let paneDeadNote = "";
    let cleanedRaw = raw;
    const metaMatch = /^__CTF_PANE_META__=([^\n]*)\n?/.exec(cleanedRaw);
    if (metaMatch) {
      cleanedRaw = cleanedRaw.slice(metaMatch[0].length);
      const [deadFlag, exitStatus] = (metaMatch[1] ?? "").split(":");
      if (deadFlag === "1") {
        paneDeadNote = ` [PANE EXITED status=${exitStatus || "?"} — process terminated; reopen with tty_open]`;
      }
    }

    const trimmed = cleanedRaw.replace(/\s+$/g, "");
    const curLines = trimmed.split("\n");
    const prevLines = this.lastCaptureLines.get(session);
    this.lastCaptureLines.set(session, curLines);

    let body = trimmed;
    let headerSuffix = "";
    if (allowDiff && prevLines && prevLines.length > 0 && curLines.length === prevLines.length) {
      let identical = true;
      for (let i = 0; i < curLines.length; i++) {
        if (curLines[i] !== prevLines[i]) {
          identical = false;
          break;
        }
      }
      if (identical) {
        const tailLines = curLines.slice(-8).join("\n");
        return `[tty:${name} (NO NEW OUTPUT since last read — wait longer with waitMs, send Enter/C-c, or check if prompt is waiting)${paneDeadNote}]\n${tailLines}`;
      }
    }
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
      } else {
        // Scroll-aware suffix overlap: find if a tail block of prevLines shifted upward into curLines
        const anchorLen = Math.min(6, prevLines.length);
        const tailAnchor = prevLines.slice(-anchorLen).join("\n");
        if (tailAnchor.trim().length >= 20) {
          for (let idx = curLines.length - anchorLen - 1; idx >= 4; idx--) {
            if (curLines.slice(idx, idx + anchorLen).join("\n") === tailAnchor) {
              const keepFrom = Math.max(0, idx);
              body = curLines.slice(keepFrom).join("\n");
              headerSuffix = ` (scroll-diff: skipped ${keepFrom} prior lines)`;
              break;
            }
          }
        }
      }
    }

    const maxChars = 12_000;
    if (body.length <= maxChars) {
      return `[tty:${name}${headerSuffix}${paneDeadNote}]\n${body}`;
    }
    return `[tty:${name}${headerSuffix}${paneDeadNote} (truncated to last ${maxChars} chars)]\n${body.slice(-maxChars)}`;
  }
}
