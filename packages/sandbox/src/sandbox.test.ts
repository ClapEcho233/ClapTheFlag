import { EventEmitter } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough, Readable } from "node:stream";
import { describe, expect, it } from "vitest";
import {
  extractSingleFileFromTar,
  HeadTailBuffer,
  MockSandboxHandle,
  packDirectoryToTar,
  packSingleFileToTar,
  sanitizeSessionName,
  shellQuote,
  SshDockerAgent,
  TmuxTtyManager,
} from "./index.js";

describe("@claptheflag/sandbox", () => {
  it("packs and extracts single file and directory tar archives cleanly", async () => {
    const payload = Buffer.from("hello ctf binary \x00\x01\x02", "binary");
    const singleTar = await packSingleFileToTar("/work/exp.py", payload);
    const extracted = await extractSingleFileFromTar(Readable.from([singleTar]));
    expect(extracted.equals(payload)).toBe(true);

    const dir = mkdtempSync(join(tmpdir(), "ctf-tar-test-"));
    try {
      writeFileSync(join(dir, "chall.txt"), "flag_clue=42");
      const dirTar = await packDirectoryToTar(dir);
      const fileOut = await extractSingleFileFromTar(Readable.from([dirTar]));
      expect(fileOut.toString("utf8")).toBe("flag_clue=42");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("safely quotes shell strings and builds tmux tty commands", async () => {
    expect(shellQuote("it's a test")).toBe("'it'\\''s a test'");
    expect(sanitizeSessionName("gdb/vuln #1")).toBe("ctf_gdb_vuln__1");

    const seen: string[] = [];
    const tty = new TmuxTtyManager(async (cmd) => {
      seen.push(cmd);
      return {
        stdout: "pwndbg> ",
        stderr: "",
        combined: "pwndbg> ",
        exitCode: 0,
        timedOut: false,
        durationMs: 10,
        truncated: false,
      };
    });

    const opened = await tty.open("dbg", "gdb ./vuln");
    expect(opened).toContain("[tty:dbg]");
    expect(seen[0]).toContain("tmux new-session -d -s 'ctf_dbg'");
    expect(seen[0]).toContain("set pagination off");
    expect(seen[0]).toContain("remain-on-exit on");

    const sent = await tty.send("dbg", "b *main", { waitMs: 100 });
    expect(sent).toContain("pwndbg>");
    expect(sent).toContain("NO NEW OUTPUT");
    expect(seen[1]).toContain("send-keys -t 'ctf_dbg' -l -- 'b *main'");

    await tty.send("dbg", "", { specialKey: "C-c", waitMs: 100 });
    expect(seen[2]).toContain("send-keys -t 'ctf_dbg' 'C-c'");

    await tty.send("dbg", "", { specialKey: "Up", waitMs: 100 });
    expect(seen[3]).toContain("send-keys -t 'ctf_dbg' 'Up'");

    // R24: passing BOTH `input` and `specialKey` emits literal input FIRST then specialKey (never silently drops input)
    await tty.send("dbg", "x/4gx $rsp", { specialKey: "Enter", waitMs: 100 });
    expect(seen[4]).toContain("send-keys -t 'ctf_dbg' -l -- 'x/4gx $rsp'");
    expect(seen[4]).toContain("send-keys -t 'ctf_dbg' 'Enter'");

    // R24: env-prefixed & gdb-multiarch invocations still disable pagination
    await tty.open("dbg2", "TERM=xterm gdb-multiarch ./arm_bin");
    expect(seen[5]).toContain("set pagination off");

    await tty.close("dbg");
    expect(seen[6]).toContain("kill-session -t 'ctf_dbg'");
  });

  it("supports MockSandboxHandle virtual filesystem and tty", async () => {
    const sbx = new MockSandboxHandle("ctf-base");
    await sbx.writeFile("notes.txt", "offset=0x40");
    expect((await sbx.readFile("/work/notes.txt")).toString("utf8")).toBe("offset=0x40");
    await expect(sbx.access("/work/missing")).rejects.toThrow("ENOENT");
    expect(await sbx.ttyOpen("nc1", "nc target 1337")).toContain("started: nc target 1337");
  });

  it("multiplexes Docker API channels over a single persistent SshClient and reconnects on drop", async () => {
    let connectCalls = 0;
    let forwardCalls = 0;
    let failFirstForward = false;

    const createMockClient = () => {
      const ee = new EventEmitter() as any;
      let ended = false;
      ee._sock = {
        setNoDelay: () => {},
        setKeepAlive: () => {},
        ref: () => {},
        unref: () => {},
      };
      ee.connect = () => {
        connectCalls += 1;
        setTimeout(() => ee.emit("ready"), 5);
      };
      ee.openssh_forwardOutStreamLocal = (_path: string, cb: (err: Error | null, stream?: any) => void) => {
        forwardCalls += 1;
        if (failFirstForward) {
          failFirstForward = false;
          cb(new Error("stale channel"));
          return;
        }
        const s = new PassThrough();
        cb(null, s);
      };
      ee.end = () => {
        if (!ended) {
          ended = true;
          ee.emit("close");
        }
      };
      return ee;
    };

    const agent = new SshDockerAgent({
      host: "127.0.0.1",
      port: 22,
      username: "root",
      privateKey: Buffer.from("dummy"),
      remoteSocketPath: "/var/run/docker.sock",
      idleTimeoutMs: 5000,
      createClient: createMockClient,
    });

    try {
      // 5 concurrent createConnection calls must coalesce into 1 SSH connect + 5 streamlocal forwards
      const openOne = () =>
        new Promise<PassThrough>((resolve, reject) => {
          agent.createConnection({}, (err, stream) => {
            if (err) reject(err);
            else resolve(stream);
          });
        });

      const streams = await Promise.all([openOne(), openOne(), openOne(), openOne(), openOne()]);
      expect(connectCalls).toBe(1);
      expect(forwardCalls).toBe(5);
      streams.forEach((s) => s.destroy());

      // Stale channel error must trigger automatic reconnect & retry once
      failFirstForward = true;
      const recovered = await openOne();
      expect(connectCalls).toBe(2);
      expect(forwardCalls).toBe(7); // 5 + 1 failed + 1 retry
      recovered.destroy();
    } finally {
      agent.destroy();
    }
  });

  it("preserves both head and tail on overflow in HeadTailBuffer", () => {
    const small = new HeadTailBuffer(512);
    small.append(Buffer.from("hello world"));
    expect(small.truncated).toBe(false);
    expect(small.toString()).toBe("hello world");

    const big = new HeadTailBuffer(300);
    big.append(Buffer.from("HEAD_BANNER_" + "A".repeat(400) + "_TAIL_FLAG{ok}"));
    expect(big.truncated).toBe(true);
    const out = big.toString();
    expect(out.startsWith("HEAD_BANNER_")).toBe(true);
    expect(out).toContain("TRUNCATED: omitted");
    expect(out.endsWith("_TAIL_FLAG{ok}")).toBe(true);
  });
});
