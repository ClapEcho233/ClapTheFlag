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
    const gdbRe =
      /(^|(?:&&|;)\s*)(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|"[^"]*"|\S+)|env|timeout\s+(?:-[ks]\s+\S+\s+)?\S+)\s+)*(?:\/usr\/bin\/)?gdb(?:-multiarch)?\b/;
    const isGdb = gdbRe.test(command);
    const maxPolls = isGdb ? 25 : 8; // up to ~3.75s for GEF/gdb startup on large binaries, ~1.2s normal (exits early once settled!)
    // Disable GDB pagination, confirmation prompts, debuginfod network stalls, and ASLR toggle failures automatically
    let launchCmd = command;
    if (isGdb && !/set\s+pagination\s+off/.test(command)) {
      launchCmd = command.replace(
        gdbRe,
        (m) =>
          `${m} -ex 'set pagination off' -ex 'set confirm off' -ex 'set debuginfod enabled off' -ex 'set disable-randomization off'`,
      );
    }
    // Set remain-on-exit atomically via `; set-option` chained inside the single tmux invocation
    // and run via `bash -lc` so shell syntax (pipes, redirects, PATH) works reliably.
    const wrappedShellCmd = `bash -lc ${shellQuote(launchCmd)}`;
    const pollWait =
      `_prev=""; _st=0; for _i in $(seq 1 ${maxPolls}); do sleep 0.15; ` +
      `_d="$(tmux display-message -p -t ${shellQuote(session)} '#{pane_dead}' 2>/dev/null || echo 1)"; ` +
      `_cur="$(tmux capture-pane -p -J -t ${shellQuote(session)} -S -120 2>/dev/null)"; ` +
      `[ "$_d" = "1" ] && break; ` +
      `if [ -n "$_cur" ] && [ "$_cur" = "$_prev" ]; then _st=$((_st+1)); [ $_st -ge 2 ] && break; else _st=0; fi; ` +
      `_prev="$_cur"; done`;
    const cmd = [
      `tmux kill-session -t ${shellQuote(session)} 2>/dev/null || true`,
      `tmux new-session -d -s ${shellQuote(session)} -x 160 -y 48 -c /work ${shellQuote(wrappedShellCmd)} \\; set-option -t ${shellQuote(session)} remain-on-exit on`,
      pollWait,
      `printf '__CTF_PANE_META__=%s\\n' "$(tmux display-message -p -t ${shellQuote(session)} '#{pane_dead}:#{pane_dead_status}' 2>/dev/null || echo '0:0')"`,
      `tmux capture-pane -p -J -t ${shellQuote(session)} -S -120`,
    ].join(" && ");

    const res = await this.execFn(cmd, { timeoutMs: 15_000 });
    if (res.exitCode !== 0 && !res.stdout) {
      throw new Error(`Failed to open tty session '${name}': ${res.combined.trim()}`);
    }
    return this.formatCapture(name, session, res.stdout, false);
  }

  async send(name: string, input: string, options?: TtySendOptions): Promise<string> {
    const session = sanitizeSessionName(name);
    const waitMs = Math.min(Math.max(options?.waitMs ?? 1200, 100), 10_000);
    const maxPolls = Math.max(1, Math.min(65, Math.ceil(waitMs / 150)));
    const lines = Math.min(Math.max(options?.lines ?? 120, 10), 400);

    // Emit literal `input` BEFORE `specialKey` when BOTH are provided (never silently drop `input`!)
    const sendParts: string[] = [];
    if (input.length > 0) {
      sendParts.push(`tmux send-keys -t ${shellQuote(session)} -l -- ${shellQuote(input)}`);
    }
    if (options?.specialKey) {
      sendParts.push(`tmux send-keys -t ${shellQuote(session)} ${shellQuote(options.specialKey)}`);
    } else if (options?.pressEnter !== false) {
      sendParts.push(`tmux send-keys -t ${shellQuote(session)} Enter`);
    }
    const settlePollsNeeded = waitMs >= 2000 ? 5 : 3;
    const adaptivePoll =
      `_chg=0; _st=0; _prev="$_before"; for _i in $(seq 1 ${maxPolls}); do sleep 0.15; ` +
      `_d="$(tmux display-message -p -t ${shellQuote(session)} '#{pane_dead}' 2>/dev/null || echo 1)"; ` +
      `_cur="$(tmux capture-pane -p -J -t ${shellQuote(session)} -S -${lines} 2>/dev/null)"; ` +
      `[ "$_d" = "1" ] && break; ` +
      `if [ "$_cur" != "$_before" ]; then _chg=1; fi; ` +
      `if [ "$_chg" = "1" ] && [ "$_cur" = "$_prev" ]; then _st=$((_st+1)); [ $_st -ge ${settlePollsNeeded} ] && break; else _st=0; fi; ` +
      `_prev="$_cur"; done`;
    const sendChain =
      sendParts.length > 0
        ? `_before="$(tmux capture-pane -p -J -t ${shellQuote(session)} -S -${lines} 2>/dev/null)" && ${sendParts.join(" && ")} && ${adaptivePoll}`
        : `_before="$(tmux capture-pane -p -J -t ${shellQuote(session)} -S -${lines} 2>/dev/null)" && ${adaptivePoll}`;

    const cmd = [
      `tmux has-session -t ${shellQuote(session)}`,
      `DEAD="$(tmux display-message -p -t ${shellQuote(session)} '#{pane_dead}:#{pane_dead_status}' 2>/dev/null || echo '0:0')"`,
      `if [ "\${DEAD%%:*}" != "1" ]; then ${sendChain}; DEAD="$(tmux display-message -p -t ${shellQuote(session)} '#{pane_dead}:#{pane_dead_status}' 2>/dev/null || echo '0:0')"; fi`,
      `printf '__CTF_PANE_META__=%s\\n' "$DEAD"`,
      `tmux capture-pane -p -J -t ${shellQuote(session)} -S -${lines}`,
    ].join(" && ");

    const res = await this.execFn(cmd, { timeoutMs: waitMs + 10_000 });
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
