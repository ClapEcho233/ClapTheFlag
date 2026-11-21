import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { describe, expect, it } from "vitest";
import {
  extractSingleFileFromTar,
  MockSandboxHandle,
  packDirectoryToTar,
  packSingleFileToTar,
  sanitizeSessionName,
  shellQuote,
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

    const sent = await tty.send("dbg", "b *main", { waitMs: 100 });
    expect(sent).toContain("pwndbg>");
    expect(seen[1]).toContain("send-keys -t 'ctf_dbg' -l -- 'b *main'");

    await tty.send("dbg", "", { specialKey: "C-c", waitMs: 100 });
    expect(seen[2]).toContain("send-keys -t 'ctf_dbg' 'C-c'");

    await tty.close("dbg");
    expect(seen[3]).toContain("kill-session -t 'ctf_dbg'");
  });

  it("supports MockSandboxHandle virtual filesystem and tty", async () => {
    const sbx = new MockSandboxHandle("ctf-base");
    await sbx.writeFile("notes.txt", "offset=0x40");
    expect((await sbx.readFile("/work/notes.txt")).toString("utf8")).toBe("offset=0x40");
    await expect(sbx.access("/work/missing")).rejects.toThrow("ENOENT");
    expect(await sbx.ttyOpen("nc1", "nc target 1337")).toContain("started: nc target 1337");
  });
});
