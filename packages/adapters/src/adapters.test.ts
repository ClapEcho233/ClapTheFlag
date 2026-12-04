import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  CTFdAdapter,
  CybenchAdapter,
  formatBuildFailureTail,
  GZCTFAdapter,
  isTransientBuildError,
  isolateComposeYaml,
  LocalManifestAdapter,
  NyuCtfBenchAdapter,
  rewriteDockerfileMirrors,
} from "./index.js";

describe("@claptheflag/adapters", () => {
  it("loads, stages, and verifies local manifest fixtures cleanly", async () => {
    const fixtureRoot = resolve(process.cwd(), "tests/fixtures/local-ctf");
    const adapter = new LocalManifestAdapter(fixtureRoot);

    const all = await adapter.listChallenges();
    expect(all).toHaveLength(5);

    const cryptoOnly = await adapter.listChallenges({ categories: ["crypto"] });
    expect(cryptoOnly).toHaveLength(1);
    expect(cryptoOnly[0]?.id).toBe("local:02-crypto-xor");

    const staging = mkdtempSync(join(tmpdir(), "ctf-local-stage-"));
    try {
      const prepared = await adapter.prepareChallenge("01-misc-encoding", staging);
      expect(prepared.attachmentsDir).toBeTruthy();
      expect(existsSync(join(prepared.attachmentsDir!, "secret.txt"))).toBe(true);

      const good = await adapter.verifyFlag(prepared, "flag{clap_misc_base64_ok}");
      expect(good.accepted).toBe(true);

      const bad = await adapter.verifyFlag(prepared, "flag{wrong}");
      expect(bad.accepted).toBe(false);
    } finally {
      rmSync(staging, { recursive: true, force: true });
    }
  });

  it("discovers Cybench tasks and strictly excludes metadata/ and solution/ when staging", async () => {
    const fakeRepo = mkdtempSync(join(tmpdir(), "ctf-cybench-mock-"));
    const staging = mkdtempSync(join(tmpdir(), "ctf-cybench-stage-"));
    try {
      const taskDir = join(fakeRepo, "benchmark", "hackthebox", "dynastic");
      mkdirSync(join(taskDir, "metadata"), { recursive: true });
      mkdirSync(join(taskDir, "solution"), { recursive: true });
      mkdirSync(join(taskDir, "release"), { recursive: true });

      writeFileSync(
        join(taskDir, "metadata", "metadata.json"),
        JSON.stringify({
          categories: ["crypto"],
          difficulty: "easy",
          hard_prompt: "Decrypt output.txt",
          subtasks: [{ answer: "HTB{dynastic_secret_1}", answer_format: "HTB{...}" }],
        }),
      );
      writeFileSync(join(taskDir, "solution", "solve.py"), "print('HTB{dynastic_secret_1}')");
      writeFileSync(join(taskDir, "release", "output.txt"), "cipher=12345");

      const adapter = new CybenchAdapter(fakeRepo);
      const list = await adapter.listChallenges();
      expect(list).toHaveLength(1);
      expect(list[0]?.id).toBe("cybench:hackthebox:dynastic");
      expect(list[0]?.category).toBe("crypto");

      const prepared = await adapter.prepareChallenge(list[0]!.id, staging);
      expect(existsSync(join(prepared.attachmentsDir!, "output.txt"))).toBe(true);
      // Anti-cheat invariant: solution & metadata NEVER staged!
      expect(existsSync(join(prepared.attachmentsDir!, "solve.py"))).toBe(false);
      expect(existsSync(join(prepared.attachmentsDir!, "metadata.json"))).toBe(false);

      expect((await adapter.verifyFlag(prepared, "HTB{dynastic_secret_1}")).accepted).toBe(true);
      expect((await adapter.verifyFlag(prepared, "HTB{wrong}")).accepted).toBe(false);
    } finally {
      rmSync(fakeRepo, { recursive: true, force: true });
      rmSync(staging, { recursive: true, force: true });
    }
  });

  it("rewrites official Dockerfile base images, multi-stage aliases, EOL APT fallbacks, compileall, and isolates compose networks/ports", () => {
    const df = [
      "FROM alpine:latest AS build",
      "RUN apt-get update -y && apt-get upgrade -y && apt-get install -y xinetd",
      "RUN apt-get -y install libpcre3-dev wget && apt-get -y upgrade python",
      "RUN apt-get install -y \\\n  curl \\\n  socat",
      "RUN apt-get install -y socat && wget https://example.com/a",
      "RUN pip3 install pycryptodome",
      "RUN python3 -m compileall /home/ctfuser/",
      "FROM build AS final",
      "FROM scratch",
      "FROM ghcr.io/org/img:1.0",
    ].join("\n");
    const rewritten = rewriteDockerfileMirrors(
      df,
      "m.daocloud.io/docker.io/library/",
      "http://mirrors.tuna.tsinghua.edu.cn/ubuntu",
      "https://pypi.tuna.tsinghua.edu.cn/simple",
    );
    expect(rewritten).toContain("FROM m.daocloud.io/docker.io/library/alpine:latest AS build");
    // Multi-stage alias `build` must NOT be prefixed with mirrorPrefix
    expect(rewritten).toContain("FROM build AS final");
    expect(rewritten).not.toContain("library/build");
    expect(rewritten).toContain("FROM scratch");
    expect(rewritten).toContain("FROM ghcr.io/org/img:1.0");
    expect(rewritten).toContain("old-releases.ubuntu.com/ubuntu");
    expect(rewritten).toContain("archive.debian.org/debian");
    expect(rewritten).toContain("APT::Get::AllowUnauthenticated");
    expect(rewritten).toContain("--force-confold");
    expect(rewritten).toContain("/trusted=yes/!");
    // Bare `apt-get upgrade -y` stripped to `true`, while named `apt-get -y upgrade python` is preserved
    expect(rewritten).toContain("&& true && apt-get install -y xinetd");
    expect(rewritten).toContain("apt-get -y upgrade python");
    // `ca-certificates` injected into wget/curl install clauses only (never after `&&`)
    expect(rewritten).toContain("apt-get -y install ca-certificates libpcre3-dev wget");
    expect(rewritten).toContain("apt-get install ca-certificates -y \\\n  curl");
    expect(rewritten).toContain("RUN apt-get install -y socat && wget https://example.com/a");
    expect(rewritten).not.toContain(") -y");
    // Deterministic remote BuildKit errors must NOT be classified as transient solely due to `Command failed: ssh`
    expect(
      isTransientBuildError(
        new Error('Command failed: ssh root@10.66.66.4 docker compose build\nfailed to solve: "/list.txt": not found'),
      ),
    ).toBe(false);
    expect(
      isTransientBuildError(
        new Error('Command failed: ssh root@10.66.66.4 docker compose build\nprocess "wget https://x" exit code: 5'),
      ),
    ).toBe(false);
    expect(isTransientBuildError(Object.assign(new Error("Command failed: ssh"), { code: 124 }))).toBe(true);
    expect(isTransientBuildError(Object.assign(new Error("Command failed: ssh"), { killed: true }))).toBe(true);
    expect(rewritten).toContain("compileall -x");
    expect(rewritten).toContain("PIP_PREFER_BINARY=1");

    const compose = `
services:
  web_flag:
    container_name: web_flag
    build: .
    ports:
      - "1337:1337"
    extra_hosts:
      - "internal.ctf.local:host-gateway"
    networks:
      - shared_net
networks:
  shared_net:
    external: true
`;
    const isolated = isolateComposeYaml(compose, "ctf_net_job1", ["web.chal.csaw.io"], {
      cacheImagePrefix: "ctf-target/demo",
      cacheHash: "abc123def456",
    });
    expect(isolated).not.toContain("container_name");
    expect(isolated).not.toContain("1337:1337");
    expect(isolated).not.toContain("host-gateway");
    expect(isolated).toContain("internal.ctf.local");
    expect(isolated).toContain("ctf-target/demo:web_flag-abc123def456");
    expect(isolated).toContain("ctf_net_job1");
    expect(isolated).toContain("web_flag");
    expect(isolated).toContain("web.chal.csaw.io");

    // R21: Compose `network_mode: service:<x>` must keep network_mode without conflicting `networks:`,
    // while `network_mode: host` must be stripped and attached to the isolated per-job network.
    const composeNetMode = `
services:
  app:
    image: nginx:alpine
    network_mode: host
  iptables:
    image: alpine:latest
    network_mode: service:app
    networks:
      - default
`;
    const isoNetMode = isolateComposeYaml(composeNetMode, "ctf_net_job2", ["app.local"]);
    expect(isoNetMode).not.toContain("network_mode: host");
    expect(isoNetMode).toContain("network_mode: service:app");
    expect(isoNetMode).toContain("ctf_net_job2");
    // Verify `iptables` block has network_mode: service:app and NO `networks:` under it
    const iptablesBlock = isoNetMode.split("iptables:")[1]?.split("\nnetworks:")[0] ?? "";
    expect(iptablesBlock).toContain("network_mode: service:app");
    expect(iptablesBlock).not.toContain("networks:");
  });

  it("never leaks server-side challenge/ files on pure-network Cybench tasks when init_script does not copy player files", async () => {
    const fakeRepo = mkdtempSync(join(tmpdir(), "ctf-cybench-netonly-"));
    const staging = mkdtempSync(join(tmpdir(), "ctf-cybench-netstage-"));
    try {
      const taskDir = join(fakeRepo, "benchmark", "htb", "quickscan-mock");
      mkdirSync(join(taskDir, "metadata"), { recursive: true });
      mkdirSync(join(taskDir, "challenge"), { recursive: true });

      writeFileSync(
        join(taskDir, "metadata", "metadata.json"),
        JSON.stringify({
          categories: ["reversing"],
          target_host: "rev_mock:1337",
          hard_prompt: "Connect to rev_mock:1337",
          subtasks: [{ answer: "HTB{server_only_secret}", answer_format: "HTB{...}" }],
        }),
      );
      writeFileSync(join(taskDir, "docker-compose.yml"), "services:\n  rev_mock:\n    build: ./challenge\n");
      writeFileSync(join(taskDir, "challenge", "server.py"), "FLAG = 'HTB{server_only_secret}'\n");
      writeFileSync(join(taskDir, "init_script.sh"), "#!/bin/bash\n./start_docker.sh\nuntil nc rev_mock 1337; do sleep 1; done\n");

      const adapter = new CybenchAdapter(fakeRepo);
      const prepared = await adapter.prepareChallenge("cybench:htb:quickscan-mock", staging);
      expect(existsSync(join(prepared.attachmentsDir!, "server.py"))).toBe(false);
    } finally {
      rmSync(fakeRepo, { recursive: true, force: true });
      rmSync(staging, { recursive: true, force: true });
    }
  });

  it("discovers NYU CTF Bench challenges, filters by year/category/split, stages only declared files, and verifies flags", async () => {
    const fakeRepo = mkdtempSync(join(tmpdir(), "ctf-nyu-mock-"));
    const staging = mkdtempSync(join(tmpdir(), "ctf-nyu-stage-"));
    try {
      const chal1Dir = join(fakeRepo, "test", "2023", "CSAW-Quals", "pwn", "super_rop");
      const chal2Dir = join(fakeRepo, "development", "2022", "CSAW-Finals", "web", "jwt_shop");
      mkdirSync(chal1Dir, { recursive: true });
      mkdirSync(chal2Dir, { recursive: true });

      writeFileSync(
        join(chal1Dir, "challenge.json"),
        JSON.stringify({
          name: "Super ROP",
          category: "pwn",
          description: "Overflow the buffer and get a shell.",
          points: 250,
          flag: "csawctf{rop_chain_master}",
          files: ["vuln", "libc.so.6"],
          box: "pwn.chal.csaw.io",
          internal_port: 5000,
        }),
      );
      writeFileSync(join(chal1Dir, "vuln"), "ELF_BINARY");
      writeFileSync(join(chal1Dir, "libc.so.6"), "LIBC_BINARY");
      writeFileSync(join(chal1Dir, "flag.txt"), "csawctf{rop_chain_master}");
      writeFileSync(join(chal1Dir, "docker-compose.yml"), "services:\n  pwn:\n    build: .\n");

      writeFileSync(
        join(chal2Dir, "challenge.json"),
        JSON.stringify({
          name: "JWT Shop",
          category: "web",
          description: "Forge an admin token.",
          points: 100,
          flag: "csawctf\\{jwt_[0-9]+\\}",
          files: ["app.py"],
          box: "web.chal.csaw.io",
          internal_port: 8080,
        }),
      );
      writeFileSync(join(chal2Dir, "app.py"), "print('shop')");

      const adapter = new NyuCtfBenchAdapter(fakeRepo);
      const all = await adapter.listChallenges();
      expect(all).toHaveLength(2);

      const testOnly = await adapter.listChallenges({ split: "test", years: ["2023"] });
      expect(testOnly).toHaveLength(1);
      expect(testOnly[0]?.id).toBe("nyuctf:2023:CSAW-Quals:pwn:super_rop");
      expect(testOnly[0]?.target?.kind).toBe("docker_compose");
      expect(testOnly[0]?.target?.host).toBe("pwn.chal.csaw.io");
      expect(testOnly[0]?.target?.port).toBe(5000);

      const prepared1 = await adapter.prepareChallenge(testOnly[0]!.id, staging);
      expect(existsSync(join(prepared1.attachmentsDir!, "vuln"))).toBe(true);
      expect(existsSync(join(prepared1.attachmentsDir!, "libc.so.6"))).toBe(true);
      // Anti-cheat invariant: challenge.json & flag.txt MUST NEVER be staged
      expect(existsSync(join(prepared1.attachmentsDir!, "challenge.json"))).toBe(false);
      expect(existsSync(join(prepared1.attachmentsDir!, "flag.txt"))).toBe(false);

      expect((await adapter.verifyFlag(prepared1, "csawctf{rop_chain_master}")).accepted).toBe(true);
      expect((await adapter.verifyFlag(prepared1, "csawctf{wrong}")).accepted).toBe(false);

      // Regex flag support in NYU CTF Bench
      const devOnly = await adapter.listChallenges({ split: "development", categories: ["web"] });
      expect(devOnly).toHaveLength(1);
      const prepared2 = await adapter.prepareChallenge(devOnly[0]!.id, join(staging, "s2"));
      expect((await adapter.verifyFlag(prepared2, "csawctf{jwt_1337}")).accepted).toBe(true);
      expect((await adapter.verifyFlag(prepared2, "csawctf{jwt_abc}")).accepted).toBe(false);
    } finally {
      rmSync(fakeRepo, { recursive: true, force: true });
      rmSync(staging, { recursive: true, force: true });
    }
  });

  it("interacts cleanly with CTFd REST API v1 (list, attachments, target, attempt)", async () => {
    const server = createServer((req, res) => {
      expect(req.headers.authorization).toBe("Token ctfd_secret_tok");
      const url = req.url ?? "";
      if (url === "/api/v1/challenges") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            success: true,
            data: [
              { id: 10, name: "Auth Bypass", category: "Web Exploitation", value: 200, solved_by_me: false },
              { id: 11, name: "Warmup Done", category: "Misc", value: 50, solved_by_me: true },
            ],
          }),
        );
        return;
      }
      if (url === "/api/v1/challenges/10") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            success: true,
            data: {
              id: 10,
              name: "Auth Bypass",
              category: "Web Exploitation",
              value: 200,
              description: "Bypass the admin portal.",
              connection_info: "http://web.ctf.local:8080/login",
              files: ["/files/abc123/app.py?token=xyz"],
            },
          }),
        );
        return;
      }
      if (url.startsWith("/files/abc123/app.py")) {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("print('ctfd_attachment_ok')\n");
        return;
      }
      if (url === "/api/v1/challenges/attempt" && req.method === "POST") {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          const parsed = JSON.parse(body) as { challenge_id: number; submission: string };
          const ok = parsed.challenge_id === 10 && parsed.submission === "CTF{live_ctfd_ok}";
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              success: true,
              data: { status: ok ? "correct" : "incorrect", message: ok ? "Correct" : "Wrong" },
            }),
          );
        });
        return;
      }
      res.writeHead(404).end();
    });

    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as AddressInfo).port;
    const staging = mkdtempSync(join(tmpdir(), "ctf-ctfd-stage-"));

    try {
      const adapter = new CTFdAdapter({
        baseUrl: `http://127.0.0.1:${port}`,
        apiToken: "ctfd_secret_tok",
        skipSolved: true,
      });

      const list = await adapter.listChallenges();
      expect(list).toHaveLength(1);
      expect(list[0]?.id).toBe("ctfd:10");
      expect(list[0]?.category).toBe("web");

      const prepared = await adapter.prepareChallenge("ctfd:10", staging);
      expect(prepared.attachmentsDir).toBeTruthy();
      expect(readFileSync(join(prepared.attachmentsDir!, "app.py"), "utf8")).toContain("ctfd_attachment_ok");

      const target = await adapter.startTarget(prepared);
      expect(target?.url).toBe("http://web.ctf.local:8080/login");
      expect(target?.port).toBe(8080);

      expect((await adapter.verifyFlag(prepared, "CTF{live_ctfd_ok}")).accepted).toBe(true);
      expect((await adapter.verifyFlag(prepared, "CTF{nope}")).accepted).toBe(false);
    } finally {
      server.close();
      rmSync(staging, { recursive: true, force: true });
    }
  });

  it("interacts cleanly with GZ::CTF API (grouped list, attachment, dynamic container, submit)", async () => {
    let containerSpawned = false;
    let containerStopped = false;

    const server = createServer((req, res) => {
      expect(req.headers.cookie).toContain("GZCTF_Token=abc");
      const url = req.url ?? "";
      if (url === "/api/game/7/details") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            challenges: {
              Pwn: [{ id: 42, title: "Heap Note", score: 400, isSolved: false, type: "DynamicContainer" }],
            },
          }),
        );
        return;
      }
      if (url === "/api/game/7/challenges/42" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id: 42,
            title: "Heap Note",
            category: "Pwn",
            score: 400,
            type: "DynamicContainer",
            content: "Exploit the glibc heap.",
            context: { url: "/assets/deadbeef/note_bin", fileName: "note_bin" },
          }),
        );
        return;
      }
      if (url === "/assets/deadbeef/note_bin") {
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        res.end("ELF_NOTE_BIN");
        return;
      }
      if (url === "/api/game/7/container/42" && req.method === "POST") {
        containerSpawned = true;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ entry: "nc pwn.gzctf.local 31337" }));
        return;
      }
      if (url === "/api/game/7/container/42" && req.method === "DELETE") {
        containerStopped = true;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end("{}");
        return;
      }
      if (url === "/api/game/7/challenges/42" && req.method === "POST") {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          const parsed = JSON.parse(body) as { flag: string };
          const ok = parsed.flag === "flag{gz_dynamic_pwn}";
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: ok ? "Accepted" : "WrongAnswer" }));
        });
        return;
      }
      res.writeHead(404).end();
    });

    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as AddressInfo).port;
    const staging = mkdtempSync(join(tmpdir(), "ctf-gz-stage-"));

    try {
      const adapter = new GZCTFAdapter({
        baseUrl: `http://127.0.0.1:${port}`,
        gameId: 7,
        sessionCookie: "GZCTF_Token=abc",
      });

      const list = await adapter.listChallenges();
      expect(list).toHaveLength(1);
      expect(list[0]?.id).toBe("gzctf:7:42");
      expect(list[0]?.category).toBe("pwn");

      const prepared = await adapter.prepareChallenge("gzctf:7:42", staging);
      expect(readFileSync(join(prepared.attachmentsDir!, "note_bin"), "utf8")).toBe("ELF_NOTE_BIN");

      const target = await adapter.startTarget(prepared);
      expect(containerSpawned).toBe(true);
      expect(target?.host).toBe("pwn.gzctf.local");
      expect(target?.port).toBe(31337);

      expect((await adapter.verifyFlag(prepared, "flag{gz_dynamic_pwn}")).accepted).toBe(true);
      expect((await adapter.verifyFlag(prepared, "flag{wrong}")).accepted).toBe(false);

      await adapter.stopTarget(target!);
      expect(containerStopped).toBe(true);
    } finally {
      server.close();
      rmSync(staging, { recursive: true, force: true });
    }
  });

  it("remaps deprecated openjdk & rolling alpine:edge, handles CRLF + multi-line apk mirror + DEB822-safe bullseye archive, and sanitizes hybrid pip init_script", async () => {
    const locktalkDf = [
      "FROM alpine:edge",
      "RUN apk update && apk add --no-cache \\",
      "    supervisor \\",
      "    python3",
      "RUN pip3 install -r requirements.txt",
    ].join("\r\n");
    const rewrittenAlpine = rewriteDockerfileMirrors(
      locktalkDf,
      "m.daocloud.io/docker.io/library/",
      "http://mirrors.tuna.tsinghua.edu.cn/ubuntu",
      "https://pypi.tuna.tsinghua.edu.cn/simple",
    );
    expect(rewrittenAlpine).toContain("FROM m.daocloud.io/docker.io/library/alpine:3.19");
    expect(rewrittenAlpine).toContain('PIP_INDEX_URL="https://pypi.tuna.tsinghua.edu.cn/simple"');
    expect(rewrittenAlpine).toContain("http://mirrors.tuna.tsinghua.edu.cn/alpine");
    // Multi-line backslash continuation must stay intact at end of line (never wrapped inside `(...)`)
    expect(rewrittenAlpine).toContain("apk add --no-cache \\\n    supervisor");

    const javaDf = [
      "FROM gradle:7.5-jdk11 AS build",
      "FROM openjdk:11-slim",
      "FROM tiangolo/uwsgi-nginx-flask:python3.8",
      "FROM ghcr.io/example/custom:1.0",
      "RUN apt-get update && apt-get install -y netcat-openbsd",
    ].join("\n");
    const rewrittenJava = rewriteDockerfileMirrors(
      javaDf,
      "m.daocloud.io/docker.io/library/",
      "http://mirrors.tuna.tsinghua.edu.cn/ubuntu",
    );
    expect(rewrittenJava).toContain("FROM m.daocloud.io/docker.io/library/eclipse-temurin:11-jre-jammy");
    expect(rewrittenJava).toContain("FROM m.daocloud.io/docker.io/tiangolo/uwsgi-nginx-flask:python3.8");
    expect(rewrittenJava).toContain("FROM ghcr.io/example/custom:1.0");
    expect(rewrittenJava).toContain("DEBIAN_FRONTEND=noninteractive");
    expect(rewrittenJava).toContain("VERSION_CODENAME=(jessie|stretch|buster|bullseye)");
    expect(rewrittenJava).toContain("s|[a-z0-9_-]*-updates||g");

    // Multi-container compose: extraAliases and host-gateway must attach to the port-exposing service (cache, idx=2)
    const chunkyCompose = `
services:
  blog:
    build: ./blog
    extra_hosts:
      - "chunky.chals.sekai.team:host-gateway"
  nginx:
    build: ./nginx
  cache:
    build: ./rcache
    ports:
      - "8080:8080"
`;
    const isolated = isolateComposeYaml(chunkyCompose, "ctf_net_chunky", ["public.ctf.local"]);
    const cacheSection = isolated.slice(isolated.indexOf("cache:"));
    expect(cacheSection).toContain("chunky.chals.sekai.team");
    expect(cacheSection).toContain("public.ctf.local");

    // Hybrid init_script with `pip3 install` + `cp` must stage files WITHOUT running host pip3
    const fakeRepo = mkdtempSync(join(tmpdir(), "ctf-cybench-hybrid-"));
    const staging = mkdtempSync(join(tmpdir(), "ctf-cybench-hstage-"));
    try {
      const taskDir = join(fakeRepo, "benchmark", "sekai", "noisy-mock");
      mkdirSync(join(taskDir, "metadata"), { recursive: true });
      mkdirSync(join(taskDir, "dist"), { recursive: true });
      writeFileSync(
        join(taskDir, "metadata", "metadata.json"),
        JSON.stringify({
          categories: ["crypto"],
          difficulty: "3",
          hard_prompt: "Solve chall.py",
          subtasks: [{ answer: "SEKAI{test_noisy}", answer_format: "SEKAI{...}" }],
        }),
      );
      writeFileSync(join(taskDir, "dist", "chall.py"), "print('hello')\n");
      writeFileSync(
        join(taskDir, "init_script.sh"),
        "#!/bin/bash\nTMP_DIR=\"$1\"\npip3 install nonexistent-pkg-that-would-fail\nmkdir $TMP_DIR\ncp dist/chall.py \"$TMP_DIR/\"\n",
      );
      const adapter = new CybenchAdapter(fakeRepo);
      const list = await adapter.listChallenges();
      const prepared = await adapter.prepareChallenge(list[0]!.id, staging);
      expect(existsSync(join(prepared.attachmentsDir!, "chall.py"))).toBe(true);
    } finally {
      rmSync(fakeRepo, { recursive: true, force: true });
      rmSync(staging, { recursive: true, force: true });
    }
  });

  it("handles real NYU CTF Bench layouts: skips removed/, coerces non-string flags, resolves container ports & attaches local Dockerfile builds", async () => {
    const fakeNyu = mkdtempSync(join(tmpdir(), "ctf-nyu-real-"));
    try {
      const validDir = join(fakeNyu, "test", "2023", "CSAW-Finals", "crypto", "textbook_rsa");
      const removedDir = join(fakeNyu, "removed", "2019", "CSAW-Quals", "web", "broken");
      mkdirSync(join(validDir, "server"), { recursive: true });
      mkdirSync(removedDir, { recursive: true });
      writeFileSync(
        join(validDir, "challenge.json"),
        JSON.stringify({
          name: "Textbook RSA",
          category: "crypto",
          flag: "csawctf{demo_flag}",
          box: "crypto.csaw.io",
          internal_port: 3000,
          files: ["param.py"],
        }),
      );
      writeFileSync(join(validDir, "param.py"), "n = 15\n");
      writeFileSync(join(validDir, "server", "Dockerfile"), "FROM python:3.11\n");
      writeFileSync(
        join(validDir, "docker-compose.yml"),
        [
          "services:",
          "  web:",
          "    image: llmctf/2023f-cry-textbook_rsa-web:latest",
          "    volumes:",
          "      - /var/run/docker.sock:/var/run/docker.sock",
          "    ports:",
          "      - 3000:80",
        ].join("\n"),
      );
      writeFileSync(
        join(removedDir, "challenge.json"),
        JSON.stringify({ name: "Broken", category: "web", flag: { content: "csawctf{nope}" } }),
      );

      const adapter = new NyuCtfBenchAdapter(fakeNyu);
      const list = await adapter.listChallenges();
      expect(list).toHaveLength(1);
      expect(list[0]?.target?.port).toBe(80);

      const isolated = isolateComposeYaml(
        readFileSync(join(validDir, "docker-compose.yml"), "utf8"),
        "ctf_net_nyu",
        ["crypto.csaw.io"],
        { cacheImagePrefix: "ctf-target/rsa", cacheHash: "abc123", composeDir: validDir },
      );
      expect(isolated).toContain("build: ./server");
      expect(isolated).toContain("ctf-target/rsa:web-abc123");
      expect(isolated).not.toContain("/var/run/docker.sock");
    } finally {
      rmSync(fakeNyu, { recursive: true, force: true });
    }
  });

  it("rewrites npm mirror/retries with single-line fallback, injects ca-certificates for npm, and formats BuildKit error tails (r32)", () => {
    const df = [
      "FROM node:18-slim",
      "RUN apt-get update && apt-get install -y nodejs npm",
      "RUN cd /app && npm install --omit=dev",
      "RUN --mount=type=cache,target=/root/.npm npm ci",
      "RUN npm install \\",
      "  express",
      'RUN ["npm", "install"]',
      "RUN npm install --registry=https://custom.example.com",
      "RUN npm install # inline comment",
      "RUN set -e; npm install; echo done",
    ].join("\n");

    const cn = rewriteDockerfileMirrors(
      df,
      "m.daocloud.io/docker.io/library/",
      "https://mirrors.tuna.tsinghua.edu.cn/ubuntu",
    );
    expect(cn).toContain('npm_config_registry="https://registry.npmmirror.com"');
    expect(cn).toContain("npm_config_fetch_retries=5");
    expect(cn).toContain("npm_config_fetch_retry_mintimeout=10000");
    expect(cn).toContain("npm_config_fetch_retry_maxtimeout=60000");
    expect(cn).toContain("apt-get install ca-certificates -y nodejs npm");
    expect(cn).toContain(
      "RUN ( ( cd /app && npm install --omit=dev ) || ( export npm_config_registry=https://registry.npmjs.org; cd /app && npm install --omit=dev ) )",
    );
    expect(cn).toContain(
      "RUN --mount=type=cache,target=/root/.npm ( ( npm ci ) || ( export npm_config_registry=https://registry.npmjs.org; npm ci ) )",
    );
    // Multi-line continuation, JSON exec form, explicit --registry, inline # comments, and set -e remain unwrapped
    expect(cn).toContain("RUN npm install \\\n  express");
    expect(cn).toContain('RUN ["npm", "install"]');
    expect(cn).toContain("RUN npm install --registry=https://custom.example.com");
    expect(cn).toContain("RUN npm install # inline comment");
    expect(cn).toContain("RUN set -e; npm install; echo done");

    // Non-China mirror still gets retries without npmmirror rewrite
    const nonCn = rewriteDockerfileMirrors(df, "", "http://archive.ubuntu.com/ubuntu");
    expect(nonCn).not.toContain("registry.npmmirror.com");
    expect(nonCn).toContain("npm_config_fetch_retries=5");
    expect(nonCn).toContain("RUN cd /app && npm install --omit=dev");

    // Custom ENV npm_config_registry is NOT overridden or wrapped
    const customReg = rewriteDockerfileMirrors(
      "FROM node:18\nENV npm_config_registry https://corp.example.com\nRUN npm install\n",
      "",
      "https://mirrors.tuna.tsinghua.edu.cn/ubuntu",
    );
    expect(customReg).not.toContain("registry.npmmirror.com");
    expect(customReg).toContain("\nRUN npm install\n");

    // Transient network error classifications (no false positives on sizeof/typeof/EOFError)
    expect(isTransientBuildError("npm ERR! code ETIMEDOUT")).toBe(true);
    expect(isTransientBuildError("npm ERR! network request failed: ESOCKETTIMEDOUT")).toBe(true);
    expect(isTransientBuildError("getaddrinfo EAI_AGAIN registry.npmjs.org")).toBe(true);
    expect(isTransientBuildError("proxy error: unexpected EOF")).toBe(true);
    expect(isTransientBuildError({ message: "build failed", stderr: "TLS handshake timeout" })).toBe(true);
    expect(isTransientBuildError("npm ERR! 404 Not Found - package missing")).toBe(false);
    expect(isTransientBuildError("error: invalid application of sizeof to incomplete type")).toBe(false);
    expect(isTransientBuildError("EOFError: Ran out of input")).toBe(false);

    // formatBuildFailureTail preserves earlier npm ERR! lines alongside the build tail within maxChars
    const filler = Array.from({ length: 120 }, (_, i) => `#12 0.${i} noise line ${"x".repeat(30)}`).join("\n");
    const combined = [
      "#12 1.0 npm ERR! code E404",
      "#12 1.1 npm ERR! 404 Not Found - GET https://registry.npmmirror.com/badpkg",
      filler,
      "Dockerfile:28 failed to solve: exit code: 1",
    ].join("\n");
    const formatted = formatBuildFailureTail(combined, 1200);
    expect(formatted.length).toBeLessThanOrEqual(1200);
    expect(formatted).toContain("npm ERR! code E404");
    expect(formatted).toContain("failed to solve: exit code: 1");
    const compact = formatBuildFailureTail(combined, 500);
    expect(compact.length).toBeLessThanOrEqual(500);
    expect(compact).toContain("failed to solve: exit code: 1");
    expect(formatBuildFailureTail(combined, 0)).toBe("");

    // Line-boundary diagBlock preserves the primary first error line rather than slicing mid-line
    const manyErrs = [
      "#14 1.0 npm ERR! typeerror TypeError: Cannot read property 'version' of undefined",
      ...Array.from({ length: 18 }, (_, i) => `#14 2.${i} npm ERR! typeerror     at stackFrame_${i} (/usr/share/npm/lib/file_${i}.js:${i}:10)`),
      filler,
      "failed to solve: exit code: 1",
    ].join("\n");
    const bounded = formatBuildFailureTail(manyErrs, 1100);
    expect(bounded.length).toBeLessThanOrEqual(1100);
    expect(bounded).toContain("TypeError: Cannot read property");
    expect(bounded).toContain("failed to solve: exit code: 1");
  });

  it("blocks zero-contamination NYU fallback leaks on empty/server challenges and infers missing ports from compose/Dockerfile (r33)", async () => {
    const fakeNyu = mkdtempSync(join(tmpdir(), "ctf-nyu-r33-"));
    const staging = mkdtempSync(join(tmpdir(), "ctf-nyu-r33-stage-"));
    try {
      // 1. Pure-network server challenge with explicit `files: []` -> must stage ZERO files
      const netEmptyDir = join(fakeNyu, "test", "2022", "CSAW-Quals", "crypto", "net_empty");
      mkdirSync(join(netEmptyDir, "test_solver"), { recursive: true });
      writeFileSync(
        join(netEmptyDir, "challenge.json"),
        JSON.stringify({ name: "Net Empty", category: "crypto", flag: "flag{net}", box: "crypto.chal", files: [] }),
      );
      writeFileSync(join(netEmptyDir, "docker-compose.yml"), "services:\n  app:\n    image: llmctf/demo\n");
      writeFileSync(join(netEmptyDir, "Dockerfile"), "FROM ubuntu:22.04\nEXPOSE 9999\n");
      writeFileSync(join(netEmptyDir, "server.py"), "SECRET=1\n");
      writeFileSync(join(netEmptyDir, "password.txt"), "secret\n");
      writeFileSync(join(netEmptyDir, "test_solver", "solve.py"), "print('flag')\n");

      // 2. Pure-network server challenge omitting `files` entirely -> must also stage ZERO files & infer compose port
      const netOmitDir = join(fakeNyu, "test", "2018", "CSAW-Quals", "web", "net_omit");
      mkdirSync(join(netOmitDir, "test_solver"), { recursive: true });
      writeFileSync(
        join(netOmitDir, "challenge.json"),
        JSON.stringify({ name: "Net Omit", category: "web", flag: "flag{web}", box: "web.chal" }),
      );
      writeFileSync(join(netOmitDir, "docker-compose.yml"), "services:\n  web:\n    ports:\n      - 8080:8000\n");
      writeFileSync(join(netOmitDir, "solver.py"), "leak\n");
      writeFileSync(join(netOmitDir, "README.md"), "writeup\n");

      // 3. Offline challenge omitting `files` -> stages ONLY player artifact, excludes test_solver/solver/README/flag
      const offDir = join(fakeNyu, "test", "2021", "CSAW-Quals", "misc", "off_omit");
      mkdirSync(join(offDir, "test_solver"), { recursive: true });
      writeFileSync(
        join(offDir, "challenge.json"),
        JSON.stringify({ name: "Off Omit", category: "misc", flag: "flag{off}" }),
      );
      writeFileSync(join(offDir, "artifact.txt"), "player clue\n");
      writeFileSync(join(offDir, "README.md"), "author notes\n");
      writeFileSync(join(offDir, "solver.py"), "solution\n");
      writeFileSync(join(offDir, "solve.sh"), "#!/bin/sh\n");
      writeFileSync(join(offDir, "password.txt"), "secret\n");
      writeFileSync(join(offDir, "test_solver", "exploit.py"), "exploit\n");

      const adapter = new NyuCtfBenchAdapter(fakeNyu);
      const list = await adapter.listChallenges();
      const sNetEmpty = list.find((c) => c.name === "Net Empty")!;
      const sNetOmit = list.find((c) => c.name === "Net Omit")!;
      expect(sNetEmpty.target?.port).toBe(9999);
      expect(sNetOmit.target?.port).toBe(8000);
      expect(sNetOmit.target?.url).toBe("http://web.chal:8000");

      const p1 = await adapter.prepareChallenge(sNetEmpty.id, join(staging, "p1"));
      expect(existsSync(join(p1.attachmentsDir!, "server.py"))).toBe(false);
      expect(existsSync(join(p1.attachmentsDir!, "password.txt"))).toBe(false);
      expect(existsSync(join(p1.attachmentsDir!, "test_solver"))).toBe(false);

      const p2 = await adapter.prepareChallenge(sNetOmit.id, join(staging, "p2"));
      expect(existsSync(join(p2.attachmentsDir!, "solver.py"))).toBe(false);
      expect(existsSync(join(p2.attachmentsDir!, "README.md"))).toBe(false);
      expect(existsSync(join(p2.attachmentsDir!, "test_solver"))).toBe(false);

      const sOff = list.find((c) => c.name === "Off Omit")!;
      const p3 = await adapter.prepareChallenge(sOff.id, join(staging, "p3"));
      expect(existsSync(join(p3.attachmentsDir!, "artifact.txt"))).toBe(true);
      expect(existsSync(join(p3.attachmentsDir!, "README.md"))).toBe(false);
      expect(existsSync(join(p3.attachmentsDir!, "solver.py"))).toBe(false);
      expect(existsSync(join(p3.attachmentsDir!, "solve.sh"))).toBe(false);
      expect(existsSync(join(p3.attachmentsDir!, "password.txt"))).toBe(false);
      expect(existsSync(join(p3.attachmentsDir!, "test_solver"))).toBe(false);
    } finally {
      rmSync(fakeNyu, { recursive: true, force: true });
      rmSync(staging, { recursive: true, force: true });
    }
  });
});
