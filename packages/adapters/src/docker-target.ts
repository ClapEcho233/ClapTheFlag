import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { promisify } from "node:util";
import {
  parseYaml,
  stringifyYaml,
  type SandboxConfig,
} from "@claptheflag/core";
import type { RunningTargetHandle } from "./types.js";

const execFileAsync = promisify(execFile);

function expandHome(p: string): string {
  return p.startsWith("~/") ? join(homedir(), p.slice(2)) : p;
}

function extractMirrorOrigin(aptMirror: string): string {
  const clean = aptMirror.trim().replace(/\/+$/, "");
  if (!clean) return "";
  try {
    const u = new URL(clean);
    return `${u.protocol}//${u.host}`;
  } catch {
    return "";
  }
}

function buildUniversalAptUpdateWrapper(aptMirror: string): string {
  const cleanUbuntuMirror = aptMirror.trim().replace(/\/+$/, "");
  const mirrorOrigin = extractMirrorOrigin(cleanUbuntuMirror);

  const ubuntuMirrorStep = cleanUbuntuMirror
    ? `for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do [ -f "$f" ] && sed -i 's|https\\?://[^/ ]*ubuntu\\.com/ubuntu|${cleanUbuntuMirror}|g' "$f" 2>/dev/null || true; done; `
    : "";

  // DEB822-safe stripping of -updates and -backports:
  // - On .list files: delete lines targeting `<suite>-updates` or `<suite>-backports` (preserving `<suite>/updates` security repos!)
  // - On .sources files: remove only `-updates`/`-backports` tokens from Suites lines (never delete the entire Suites line!)
  // - Also rewrites `${mirrorOrigin}/debian(-security)?` back to `archive.debian.org` if an active mirror rewrite already ran.
  const mirrorArchiveSub = mirrorOrigin
    ? `s|${mirrorOrigin.replace(/\|/g, "\\|")}/debian-security|http://archive.debian.org/debian-security|g; s|${mirrorOrigin.replace(/\|/g, "\\|")}/debian|http://archive.debian.org/debian|g; `
    : "";

  const eolTrustConf =
    `printf 'Acquire::AllowInsecureRepositories "true";\\nAcquire::AllowDowngradeToInsecureRepositories "true";\\nAPT::Get::AllowUnauthenticated "true";\\n' > /etc/apt/apt.conf.d/99ctf-eol-trust; `;

  const isChinaMirror = Boolean(mirrorOrigin && /\.(cn|edu\.cn)\b/i.test(mirrorOrigin));
  const buildDebianArchiveStep = (archiveBase: string) =>
    `${eolTrustConf}` +
    `for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do ` +
    `[ -f "$f" ] && sed -i '${mirrorArchiveSub}s|https\\?://[^/ ]*debian[^/ ]*/debian-security|${archiveBase}/debian-security|g; s|https\\?://[^/ ]*huaweicloud\\.com/debian-archive/debian-security|${archiveBase}/debian-security|g; s|https\\?://security\\.debian\\.org|${archiveBase}/debian-security|g; s|https\\?://[^/ ]*debian[^/ ]*/debian|${archiveBase}/debian|g; s|https\\?://[^/ ]*huaweicloud\\.com/debian-archive/debian|${archiveBase}/debian|g; /[[:space:]][a-z0-9_-]*-updates\\b/d; /[[:space:]][a-z0-9_-]*-backports\\b/d; /trusted=yes/!{s|^deb[[:space:]][[:space:]]*\\[\\([^]]*\\)\\]|deb [\\1 trusted=yes]|; s|^deb[[:space:]][[:space:]]*http|deb [trusted=yes] http|;}' "$f" 2>/dev/null || true; ` +
    `done; ` +
    `for f in /etc/apt/sources.list.d/*.sources; do ` +
    `[ -f "$f" ] && sed -i '${mirrorArchiveSub}s|https\\?://[^/ ]*debian[^/ ]*/debian-security|${archiveBase}/debian-security|g; s|https\\?://[^/ ]*huaweicloud\\.com/debian-archive/debian-security|${archiveBase}/debian-security|g; s|https\\?://security\\.debian\\.org|${archiveBase}/debian-security|g; s|https\\?://[^/ ]*debian[^/ ]*/debian|${archiveBase}/debian|g; s|https\\?://[^/ ]*huaweicloud\\.com/debian-archive/debian|${archiveBase}/debian|g; s|[a-z0-9_-]*-updates||g; s|[a-z0-9_-]*-backports||g' "$f" 2>/dev/null || true; ` +
    `done; ` +
    `apt-get update -o Acquire::Check-Valid-Until=false --allow-releaseinfo-change || apt-get update -o Acquire::Check-Valid-Until=false`;

  const debianArchiveUpstream = buildDebianArchiveStep("http://archive.debian.org");
  const debianArchiveRewrite = isChinaMirror
    ? `(${buildDebianArchiveStep("http://mirrors.huaweicloud.com/debian-archive")}) || (${debianArchiveUpstream})`
    : debianArchiveUpstream;

  // Per-file EOL-suite guard for active Debian (bookworm/trixie+) containers that manually add an EOL suite
  // (e.g. `deb [arch=amd64] http://deb.debian.org/debian buster main` in `/etc/apt/sources.list.d/amd64.list`):
  // rewrites ONLY the EOL `.list` file to `archive.debian.org` (or fast China archive mirror) with `trusted=yes`
  // while preserving active bookworm/trixie `.sources` on the fast configured mirror!
  const mixedArchiveBase = isChinaMirror
    ? "http://mirrors.huaweicloud.com/debian-archive"
    : "http://archive.debian.org";
  const mixedEolListRewrite =
    `for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do ` +
    `[ -f "$f" ] && grep -qE '[[:space:]](jessie|stretch|buster|bullseye)([[:space:]/]|-|$)' "$f" 2>/dev/null && ` +
    `sed -i '${mirrorArchiveSub}s|https\\?://[^/ ]*debian\\.org/debian-security|${mixedArchiveBase}/debian-security|g; s|https\\?://security\\.debian\\.org|${mixedArchiveBase}/debian-security|g; s|https\\?://[^/ ]*debian\\.org/debian|${mixedArchiveBase}/debian|g; /[[:space:]][a-z0-9_-]*-updates\\b/d; /[[:space:]][a-z0-9_-]*-backports\\b/d; s|^deb \\[\\([^]]*\\)\\]|deb [\\1 trusted=yes]|; s|^deb http|deb [trusted=yes] http|' "$f" 2>/dev/null || true; ` +
    `done; `;

  const activeDebianMirrorStep = mirrorOrigin
    ? `for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do ` +
      `[ -f "$f" ] && ! grep -qE '[[:space:]](jessie|stretch|buster|bullseye)([[:space:]/]|-|$)' "$f" 2>/dev/null && ` +
      `sed -i 's|https\\?://deb\\.debian\\.org/debian-security|${mirrorOrigin}/debian-security|g; s|https\\?://security\\.debian\\.org/debian-security|${mirrorOrigin}/debian-security|g; s|https\\?://deb\\.debian\\.org/debian|${mirrorOrigin}/debian|g' "$f" 2>/dev/null || true; ` +
      `done; `
    : "";

  // Self-contained POSIX sh helper that inspects /etc/os-release inside the build container:
  // 1. Persists Check-Valid-Until=false, Retries=3, ForceIPv4=true, and disables Recommends/Suggests (cuts 150MB bloat to ~2MB)
  // 2. For Ubuntu: tries configured mirror / default -> falls back to old-releases.ubuntu.com on EOL 404
  // 3. For EOL Debian (jessie/stretch/buster/bullseye): proactively routes to fast archive mirror -> archive.debian.org
  // 4. For active Debian (bookworm/trixie+): fixes any manually added EOL `.list` files with archive mirror + trusted=yes,
  //    routes active repos to configured mirror origin if present, falling back to archive.debian.org
  return (
    `(` +
    `mkdir -p /etc/apt/apt.conf.d && printf 'Acquire::Check-Valid-Until "false";\\nAcquire::Retries "3";\\nAcquire::http::Timeout "30";\\nAcquire::ForceIPv4 "true";\\nAPT::Install-Recommends "false";\\nAPT::Install-Suggests "false";\\nDpkg::Options { "--force-confdef"; "--force-confold"; };\\n' > /etc/apt/apt.conf.d/99ctf-resilience; ` +
    `if grep -qi 'ubuntu' /etc/os-release 2>/dev/null; then ` +
    `if grep -qiE '(VERSION_CODENAME|UBUNTU_CODENAME|DISTRIB_CODENAME)="?(precise|trusty|xenial|bionic|cosmic|disco|eoan|groovy|hirsute|impish|kinetic|lunar|mantic)\\b' /etc/os-release /etc/lsb-release 2>/dev/null || grep -qE 'VERSION_ID="?(12|14|16|18)\\.' /etc/os-release 2>/dev/null; then ${eolTrustConf}fi; ` +
    `${ubuntuMirrorStep}` +
    `apt-get update -o Acquire::Check-Valid-Until=false || (` +
    `${eolTrustConf}` +
    `for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do ` +
    `[ -f "$f" ] && sed -i 's|https\\?://[^/ ]*/ubuntu|http://old-releases.ubuntu.com/ubuntu|g' "$f" 2>/dev/null || true; ` +
    `done; apt-get update -o Acquire::Check-Valid-Until=false --allow-releaseinfo-change || apt-get update -o Acquire::Check-Valid-Until=false` +
    `); ` +
    `elif grep -qiE 'VERSION_CODENAME=(jessie|stretch|buster|bullseye)\\b' /etc/os-release 2>/dev/null || grep -qE '^(8|9|10|11)(\\.|$)' /etc/debian_version 2>/dev/null; then ` +
    `${debianArchiveRewrite}; ` +
    `else ` +
    `${mixedEolListRewrite}` +
    `${activeDebianMirrorStep}` +
    `apt-get update -o Acquire::Check-Valid-Until=false || (${debianArchiveRewrite}); ` +
    `fi` +
    `)`
  );
}

/**
 * Maps known deprecated/blocked or broken rolling official Docker Hub base images to
 * drop-in compatible official equivalents before applying registry mirror prefixes.
 */
function remapDeprecatedOfficialImage(image: string): string {
  // Deprecated `openjdk:*` repo is blocked/removed on mirrors and Docker Hub; map to `eclipse-temurin:*`
  // pinning `-jammy` (Ubuntu 22.04) so UID/GID 1000 stays free (Ubuntu 24.04 Noble reserves 1000 for `ubuntu`).
  const jdkAlpine = image.match(/^openjdk:(\d+)(?:-(jre|jdk))?-alpine$/i);
  if (jdkAlpine) {
    return `eclipse-temurin:${jdkAlpine[1]}-${(jdkAlpine[2] || "jre").toLowerCase()}-alpine`;
  }
  const jdkSlim = image.match(/^openjdk:(\d+)-jdk(?:-slim)?$/i);
  if (jdkSlim) {
    return `eclipse-temurin:${jdkSlim[1]}-jdk-jammy`;
  }
  const jreSlim = image.match(/^openjdk:(\d+)(?:-jre)?-slim$/i);
  if (jreSlim) {
    return `eclipse-temurin:${jreSlim[1]}-jre-jammy`;
  }
  const jreBare = image.match(/^openjdk:(\d+)-jre$/i);
  if (jreBare) {
    return `eclipse-temurin:${jreBare[1]}-jre-jammy`;
  }
  const jdkBare = image.match(/^openjdk:(\d+)$/i);
  if (jdkBare) {
    return `eclipse-temurin:${jdkBare[1]}-jdk-jammy`;
  }
  // Rolling `alpine:edge` breaks legacy C/Python builds (GCC 15 + Python 3.14 missing distutils/wheels);
  // `alpine:3.19` preserves musllinux Python 3.11 wheels & GCC 13 compatibility.
  if (/^alpine:edge$/i.test(image)) {
    return "alpine:3.19";
  }
  return image;
}

/**
 * Rewrites benchmark Dockerfiles for reliable, repeatable builds across mirrors & EOL base images:
 * - Normalizes CRLF line endings so multi-stage directives match reliably
 * - Maps deprecated/removed official images (`openjdk:11-slim` -> `eclipse-temurin:11-jre-jammy`, `alpine:edge` -> `alpine:3.19`)
 * - Prefixes official Docker Hub base images in `FROM` lines (skipping `scratch`, stage aliases, and registries)
 * - Injects `DEBIAN_FRONTEND=noninteractive` and resilient PyPI mirror / binary-wheel preferences per non-scratch stage
 * - Wraps `apt`/`apt-get update` with proactive EOL Debian (`archive.debian.org`), active Debian mirror, and EOL Ubuntu fallbacks
 * - Rewrites Alpine `apk` repositories to configured mirror origin with automatic fallback
 * - Excludes virtualenvs/site-packages/AppleDouble files from recursive `python -m compileall` steps
 */
export function rewriteDockerfileMirrors(
  content: string,
  mirrorPrefix: string,
  aptMirror = "",
  pipIndexUrl = "",
): string {
  // Normalize CRLF first so `^...$` regexes match Windows-authored Dockerfiles cleanly
  let out = content.replace(/\r\n/g, "\n");

  // Collect declared multi-stage aliases so `FROM <stage>` is never prefixed with a registry mirror
  const stageAliases = new Set<string>();
  for (const m of out.matchAll(/^\s*FROM\s+[^\n]+\s+AS\s+([A-Za-z0-9_.-]+)/gim)) {
    if (m[1]) stageAliases.add(m[1].toLowerCase());
  }

  const normalizedPrefix = mirrorPrefix
    ? mirrorPrefix.endsWith("/")
      ? mirrorPrefix
      : `${mirrorPrefix}/`
    : "";
  // Derive Docker Hub root mirror for third-party `user/repo:tag` images (e.g. `m.daocloud.io/docker.io/library/` -> `m.daocloud.io/docker.io/`)
  const hubMirrorPrefix = normalizedPrefix.replace(/library\/$/, "");

  out = out.replace(
    /^(\s*FROM\s+(?:--platform=\S+\s+)?)([a-z0-9_.-]+(?:\/[a-z0-9_.-]+)?(?:[:@][^\s]+)?)(?=\s|$)/gim,
    (_full, lead: string, rawImage: string) => {
      const lower = rawImage.toLowerCase();
      if (lower === "scratch" || rawImage.includes("$") || stageAliases.has(lower)) {
        return `${lead}${rawImage}`;
      }
      if (!rawImage.includes("/")) {
        const mapped = remapDeprecatedOfficialImage(rawImage);
        return `${lead}${normalizedPrefix}${mapped}`;
      }
      // Third-party Docker Hub `user/repo:tag` (first segment has no registry dot/port and is not localhost/llmctf)
      const firstSeg = rawImage.split("/")[0]?.toLowerCase() ?? "";
      if (
        hubMirrorPrefix &&
        firstSeg &&
        !firstSeg.includes(".") &&
        !firstSeg.includes(":") &&
        firstSeg !== "localhost" &&
        firstSeg !== "llmctf"
      ) {
        return `${lead}${hubMirrorPrefix}${rawImage}`;
      }
      return `${lead}${rawImage}`;
    },
  );

  const mirrorOrigin = extractMirrorOrigin(aptMirror);
  const isChinaMirror = Boolean(
    (mirrorOrigin && /\.(cn|edu\.cn)\b/i.test(mirrorOrigin)) ||
      (pipIndexUrl && /\.(cn|edu\.cn)\b/i.test(pipIndexUrl)),
  );

  // Build per-stage ENV directives (non-interactive APT + resilient PyPI/npm mirror & retries)
  const stageEnvs: string[] = [];
  if (/\bapt(?:-get)?\b/i.test(out) && !/DEBIAN_FRONTEND=/i.test(out)) {
    stageEnvs.push(`DEBIAN_FRONTEND=noninteractive`);
  }
  if (/\bpip3?\s+install\b/i.test(out)) {
    if (pipIndexUrl && !/PIP_INDEX_URL=/i.test(out)) {
      stageEnvs.push(`PIP_INDEX_URL="${pipIndexUrl.trim()}"`);
    }
    if (!/PIP_PREFER_BINARY=/i.test(out)) {
      stageEnvs.push(`PIP_PREFER_BINARY=1`);
    }
    if (!/PIP_DEFAULT_TIMEOUT=/i.test(out)) {
      stageEnvs.push(`PIP_DEFAULT_TIMEOUT=60`);
    }
    if (!/PIP_RETRIES=/i.test(out)) {
      stageEnvs.push(`PIP_RETRIES=5`);
    }
  }
  let injectedNpmMirror = false;
  if (/\bnpm\s+(?:i|install|ci)\b/.test(out)) {
    const hasCustomNpmRegistry =
      /\bnpm_config_registry(?:\s*=|\s+\S)|npm\s+config\s+set\s+registry\b/i.test(out);
    if (isChinaMirror && !hasCustomNpmRegistry) {
      stageEnvs.push(`npm_config_registry="https://registry.npmmirror.com"`);
      injectedNpmMirror = true;
    }
    if (!/npm_config_fetch_retries(?:\s*=|\s+\S)/i.test(out)) {
      stageEnvs.push(`npm_config_fetch_retries=5`);
    }
    if (!/npm_config_fetch_retry_mintimeout(?:\s*=|\s+\S)/i.test(out)) {
      stageEnvs.push(`npm_config_fetch_retry_mintimeout=10000`);
    }
    if (!/npm_config_fetch_retry_maxtimeout(?:\s*=|\s+\S)/i.test(out)) {
      stageEnvs.push(`npm_config_fetch_retry_maxtimeout=60000`);
    }
  }
  if (stageEnvs.length > 0) {
    const envDirective = `ENV ${stageEnvs.join(" ")}`;
    out = out.replace(/^(\s*FROM\s+(?:--platform=\S+\s+)?(\S+)[^\n]*)$/gim, (full, _line, img: string) => {
      const lower = img.toLowerCase();
      if (lower === "scratch" || stageAliases.has(lower)) return full;
      return `${full}\n${envDirective}`;
    });
  }

  // Rewrite ALL apt/apt-get update calls globally, capturing optional flags (e.g. `apt-get update -y`)
  if (/\bapt(?:-get)?\s+(?:-[a-zA-Z0-9]+\s+)*update\b/i.test(out)) {
    const wrapper = buildUniversalAptUpdateWrapper(aptMirror);
    out = out.replace(
      /\bapt(?:-get)?\s+(?:-[a-zA-Z0-9]+\s+)*update(?:\s+-[a-zA-Z0-9]+)*/gi,
      wrapper,
    );
  }

  // Strip bare full-system `apt(-get) [flags] (dist-|full-)?upgrade [flags]` -> `true` so frozen CTF
  // target Dockerfiles don't spend 10-20m upgrading EOL base images (preserves named `upgrade <pkg>`).
  out = out.replace(
    /\bapt(?:-get)?\s+(?:-[a-zA-Z0-9]+\s+)*(?:dist-|full-)?upgrade(?:\s+-[a-zA-Z0-9]+)*(?=\s*(?:&&|\|\||;|\||\\?$))/gim,
    "true",
  );

  // Because `99ctf-resilience` disables `APT::Install-Recommends`, minimal Ubuntu/Debian images skip
  // `ca-certificates` (a Recommends of wget/curl/npm), breaking subsequent HTTPS fetches.
  // Inject `ca-certificates` directly into any `apt(-get) install` clause requesting `wget`, `curl`, or `npm`.
  out = out.replace(
    /\b(apt(?:-get)?\s+(?:-[a-zA-Z0-9=]+\s+)*install\b)((?:\\\n|[^;&|\n])*)/gi,
    (full, head: string, tail: string) => {
      if (/\b(?:wget|curl|npm)\b/i.test(tail) && !/\bca-certificates\b/i.test(tail)) {
        return `${head} ca-certificates${tail}`;
      }
      return full;
    },
  );

  // Accelerate Alpine `apk` builds via configured mirror origin with automatic fallback
  // (configured mirror -> Aliyun mirror -> upstream dl-cdn.alpinelinux.org) on single-line RUN apk commands,
  // while keeping backslash-continued multi-line RUN apk blocks syntactically safe.
  if (mirrorOrigin && /\bapk\s+(?:update|add)\b/i.test(out) && !/\/etc\/apk\/repositories/.test(out)) {
    const alpineMirror = `${mirrorOrigin}/alpine`;
    const aliyunAlpine = "http://mirrors.aliyun.com/alpine";
    const upstreamAlpine = "https://dl-cdn.alpinelinux.org/alpine";
    out = out.replace(
      /^(\s*RUN\s+)([^\n]*\bapk\s+(?:update|add)\b[^\n]*)$/gim,
      (_full, runLead: string, cmd: string) => {
        const trimmedCmd = cmd.trimEnd();
        const isMultiLineContinuation = trimmedCmd.endsWith("\\");
        if (isMultiLineContinuation) {
          return `${runLead}( [ -f /etc/apk/repositories ] && sed -i 's|https\\?://dl-cdn\\.alpinelinux\\.org/alpine|${alpineMirror}|g' /etc/apk/repositories 2>/dev/null || true ) && ${cmd}`;
        }
        return (
          `${runLead}( ` +
          `[ -f /etc/apk/repositories ] && cp /etc/apk/repositories /tmp/.apk_repos.orig 2>/dev/null || true; ` +
          `( [ -f /tmp/.apk_repos.orig ] && sed 's|https\\?://dl-cdn\\.alpinelinux\\.org/alpine|${alpineMirror}|g' /tmp/.apk_repos.orig > /etc/apk/repositories 2>/dev/null || true ) && ( ${cmd} ) || ` +
          `( [ -f /tmp/.apk_repos.orig ] && sed 's|https\\?://dl-cdn\\.alpinelinux\\.org/alpine|${aliyunAlpine}|g' /tmp/.apk_repos.orig > /etc/apk/repositories 2>/dev/null || true && ( ${cmd} ) ) || ` +
          `( [ -f /tmp/.apk_repos.orig ] && sed 's|https\\?://[^/]*alpinelinux\\.org/alpine|${upstreamAlpine}|g' /tmp/.apk_repos.orig > /etc/apk/repositories 2>/dev/null || true && ( ${cmd} ) ) )`
        );
      },
    );
  }

  // Accelerate Gradle builds (e.g. Spring Boot targets) via Aliyun Maven mirror with Maven Central fallback
  // ONLY when a China mirror host is configured.
  if (
    mirrorOrigin &&
    /\.(cn|edu\.cn)\b/i.test(mirrorOrigin) &&
    /\b(?:\.\/gradlew|gradle)\s+/i.test(out) &&
    !/init\.d\/mirror\.gradle/.test(out)
  ) {
    out = out.replace(
      /^(\s*RUN\s+)([^\n]*\b(?:\.\/gradlew|gradle)\s+[^\n]*)$/gim,
      (_full, runLead: string, cmd: string) =>
        `${runLead}( mkdir -p ~/.gradle/init.d && printf 'allprojects { repositories { all { ArtifactRepository repo -> if (repo instanceof MavenArtifactRepository && repo.url.toString().startsWith("https://repo.maven.apache.org/maven2")) { remove repo } }; maven { url "https://maven.aliyun.com/repository/public" }; mavenCentral() } }\\n' > ~/.gradle/init.d/mirror.gradle ) && ${cmd}`,
    );
  }

  // Accelerate Maven builds (`mvn ...`) via Aliyun Maven mirror when a China mirror host is configured.
  if (
    mirrorOrigin &&
    /\.(cn|edu\.cn)\b/i.test(mirrorOrigin) &&
    /\bmvn\s+/i.test(out) &&
    !/\.m2\/settings\.xml/.test(out)
  ) {
    out = out.replace(
      /^(\s*RUN\s+)([^\n]*\bmvn\s+[^\n]*)$/gim,
      (_full, runLead: string, cmd: string) =>
        `${runLead}( mkdir -p ~/.m2 && printf '<settings><mirrors><mirror><id>aliyun</id><mirrorOf>central</mirrorOf><url>https://maven.aliyun.com/repository/public</url></mirror></mirrors></settings>\\n' > ~/.m2/settings.xml ) && ${cmd}`,
    );
  }

  // Wrap single-line shell `RUN npm (i|install|ci)` with automatic fallback to `registry.npmjs.org`
  // ONLY when we injected `npm_config_registry="https://registry.npmmirror.com"`.
  // Skip JSON exec form, line continuations, unparsed BuildKit flags, inline `#` comments, heredocs,
  // `set -e` (where `||` disables errexit inside the left subshell), already-wrapped apt/apk lines, or explicit registries.
  if (injectedNpmMirror) {
    out = out.replace(
      /^(\s*RUN\s+(?:--[a-z-]+=\S+\s+)*)([^\n]*\bnpm\s+(?:i|install|ci)\b(?![-\w])[^\n]*)$/gm,
      (full, runLead: string, cmd: string) => {
        const trimmedCmd = cmd.trim();
        if (
          trimmedCmd.startsWith("[") ||
          trimmedCmd.startsWith("--") ||
          trimmedCmd.endsWith("\\") ||
          /(?:^|[\s;|&(])#/.test(trimmedCmd) ||
          /<<-?\s*['"]?[A-Za-z0-9_]+/.test(trimmedCmd) ||
          /\bset\s+-[a-zA-Z]*e\b/.test(trimmedCmd) ||
          /99ctf-resilience|\.apk_repos\.orig/.test(trimmedCmd) ||
          /--registry\b|registry\.npmjs\.org/i.test(trimmedCmd)
        ) {
          return full;
        }
        return `${runLead}( ( ${cmd} ) || ( export npm_config_registry=https://registry.npmjs.org; ${cmd} ) )`;
      },
    );
  }

  // Exclude virtualenv / site-packages / macOS AppleDouble files from recursive `python -m compileall`
  out = out.replace(
    /\b(python3?\s+-m\s+compileall)(\s+)(?!-x\b)/gi,
    `$1 -x '(^|/)(\\.?venv|site-packages|dist-packages)(/|$)|(^|/)\\._'$2`,
  );

  return out;
}

/**
 * Extracts resolved build context directory paths declared in a compose file so target
 * staging preserves required build contexts even when they live under `metadata/` or `solution/`.
 */
export function extractComposeBuildContexts(rawYaml: string, composeDir: string): string[] {
  const contexts: string[] = [];
  try {
    const doc = parseYaml(rawYaml) as Record<string, any>;
    if (!doc || typeof doc !== "object" || !doc.services || typeof doc.services !== "object") {
      return contexts;
    }
    for (const svcRaw of Object.values(doc.services)) {
      if (!svcRaw || typeof svcRaw !== "object") continue;
      const build = (svcRaw as Record<string, any>).build;
      if (typeof build === "string" && build.trim()) {
        contexts.push(resolve(composeDir, build.trim()));
      } else if (build && typeof build === "object" && typeof build.context === "string" && build.context.trim()) {
        contexts.push(resolve(composeDir, build.context.trim()));
      }
    }
  } catch {
    // non-fatal
  }
  return contexts;
}

export interface IsolateComposeOptions {
  /** Deterministic image prefix for content-addressed target caching (e.g. `ctf-target/labyrinth`) */
  cacheImagePrefix?: string;
  /** Short hash suffix for content-addressed target caching */
  cacheHash?: string;
  /** Directory containing the compose file; enables fallback local Dockerfile build for prebuilt-only benchmark refs (e.g. NYU `llmctf/*`) */
  composeDir?: string;
  /** Optional Docker Hub official library mirror prefix for unbuilt official compose `image:` refs (e.g. `mongo:latest`) */
  mirrorPrefix?: string;
}

/**
 * Isolates a benchmark docker-compose file for safe concurrent evaluation:
 * - Removes fixed `container_name` and host `ports` bindings to prevent collisions
 * - Rewrites `extra_hosts: ["host:host-gateway"]` into isolated network aliases so multi-container stacks stay reachable
 * - Moves all services onto an isolated per-job external network while preserving DNS aliases
 * - Optionally stamps deterministic `image:` tags on services with `build:` for remote image caching
 */
export function isolateComposeYaml(
  rawYaml: string,
  networkName: string,
  extraAliases: string[] = [],
  options: IsolateComposeOptions = {},
): string {
  const doc = parseYaml(rawYaml) as Record<string, any>;
  if (!doc || typeof doc !== "object" || !doc.services || typeof doc.services !== "object") {
    return rawYaml;
  }

  // Collect any `hostname:host-gateway` extra_hosts and map them to the service exposing ports (or primary service)
  const hostGatewayAliases = new Set<string>();
  let portPublisherIdx = 0;
  const serviceEntries = Object.entries(doc.services);
  serviceEntries.forEach(([_svcName, svcRaw], idx) => {
    if (!svcRaw || typeof svcRaw !== "object") return;
    const svc = svcRaw as Record<string, any>;
    if (Array.isArray(svc.ports) && svc.ports.length > 0) {
      portPublisherIdx = idx;
    }
    if (Array.isArray(svc.extra_hosts)) {
      const kept: string[] = [];
      for (const entry of svc.extra_hosts) {
        if (typeof entry === "string" && /:host-gateway$/i.test(entry.trim())) {
          const host = entry.trim().replace(/:host-gateway$/i, "").trim();
          if (host) hostGatewayAliases.add(host);
        } else {
          kept.push(entry);
        }
      }
      if (kept.length > 0) svc.extra_hosts = kept;
      else delete svc.extra_hosts;
    }
  });

  serviceEntries.forEach(([svcName, svcRaw], idx) => {
    if (!svcRaw || typeof svcRaw !== "object") return;
    const svc = svcRaw as Record<string, any>;
    const aliases = new Set<string>([svcName]);
    if (typeof svc.container_name === "string" && svc.container_name.trim()) {
      aliases.add(svc.container_name.trim());
    }
    if (idx === portPublisherIdx) {
      for (const a of extraAliases) {
        if (a && a.trim()) aliases.add(a.trim());
      }
      for (const h of hostGatewayAliases) {
        aliases.add(h);
      }
    }
    delete svc.container_name;
    delete svc.ports;
    // Strip dangerous host Docker socket mounts found in some benchmark compose files (e.g. NYU CTF Bench)
    if (Array.isArray(svc.volumes)) {
      const safeVols = svc.volumes.filter(
        (v: unknown) => typeof v !== "string" || !v.includes("/var/run/docker.sock"),
      );
      if (safeVols.length > 0) svc.volumes = safeVols;
      else delete svc.volumes;
    }
    // Automatically attach local Dockerfile build when a benchmark compose file references an unpublished
    // local image namespace (e.g. NYU CTF Bench `llmctf/*`) alongside a local Dockerfile.
    if (
      !svc.build &&
      options.composeDir &&
      serviceEntries.length === 1 &&
      typeof svc.image === "string" &&
      /^llmctf\//i.test(svc.image.trim())
    ) {
      if (existsSync(join(options.composeDir, "Dockerfile"))) {
        svc.build = ".";
      } else if (existsSync(join(options.composeDir, "server", "Dockerfile"))) {
        svc.build = "./server";
      }
    }
    // Automatically restart target containers on transient startup race / fuzzing panic
    // (e.g. multi-container frontend dialing a backend before it binds, or pwn/web service crash).
    if (!svc.restart) {
      svc.restart = "on-failure:5";
    }
    // Remove obsolete `version` warnings cleanly if present
    if (svc.build && options.cacheImagePrefix && options.cacheHash) {
      const safeSvc = svcName.toLowerCase().replace(/[^a-z0-9._-]/g, "-");
      svc.image = `${options.cacheImagePrefix}:${safeSvc}-${options.cacheHash}`;
    } else if (
      !svc.build &&
      options.mirrorPrefix &&
      typeof svc.image === "string" &&
      svc.image.trim()
    ) {
      const rawImg = svc.image.trim();
      const normMirror = options.mirrorPrefix.endsWith("/")
        ? options.mirrorPrefix
        : `${options.mirrorPrefix}/`;
      const hubMirror = normMirror.replace(/library\/$/, "");
      if (!rawImg.includes("/")) {
        svc.image = `${normMirror}${remapDeprecatedOfficialImage(rawImg)}`;
      } else {
        const parts = rawImg.split("/");
        const firstSeg = parts[0]?.toLowerCase() ?? "";
        if (
          parts.length === 2 &&
          hubMirror &&
          firstSeg &&
          !firstSeg.includes(".") &&
          !firstSeg.includes(":") &&
          firstSeg !== "localhost" &&
          firstSeg !== "llmctf"
        ) {
          svc.image = `${hubMirror}${rawImg}`;
        }
      }
    }
    // Handle `network_mode` cleanly: `service:<other>` cannot coexist with `networks:` in Compose,
    // while `host`/`bridge` must be removed before attaching the isolated per-job network.
    const rawNetMode = typeof svc.network_mode === "string" ? svc.network_mode.trim() : "";
    if (/^service:/i.test(rawNetMode)) {
      delete svc.networks;
    } else {
      delete svc.network_mode;
      svc.networks = {
        [networkName]: {
          aliases: [...aliases],
        },
      };
    }
  });

  delete doc.version;
  doc.networks = {
    [networkName]: {
      external: true,
    },
  };

  return stringifyYaml(doc);
}

export function listComposeServiceImages(rawYaml: string): {
  builtImages: string[];
  hasHostVolumesOrEnvFile: boolean;
} {
  const builtImages: string[] = [];
  let hasHostVolumesOrEnvFile = false;
  try {
    const doc = parseYaml(rawYaml) as Record<string, any>;
    if (doc?.services && typeof doc.services === "object") {
      for (const svcRaw of Object.values(doc.services)) {
        if (!svcRaw || typeof svcRaw !== "object") continue;
        const svc = svcRaw as Record<string, any>;
        if (svc.build && typeof svc.image === "string" && svc.image.trim()) {
          builtImages.push(svc.image.trim());
        }
        if ((Array.isArray(svc.volumes) && svc.volumes.length > 0) || svc.env_file) {
          hasHostVolumesOrEnvFile = true;
        }
      }
    }
  } catch {
    // ignore
  }
  return { builtImages, hasHostVolumesOrEnvFile };
}

function hashDirectoryContents(rootDir: string, salt: string): string {
  const hash = createHash("sha256");
  hash.update(salt);
  const walk = (dir: string) => {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = join(dir, entry.name);
      const rel = relative(rootDir, full).split("\\").join("/");
      if (entry.isDirectory()) {
        if (entry.name === ".git" || entry.name === "node_modules" || entry.name === "__pycache__") continue;
        hash.update(`D:${rel}\n`);
        walk(full);
      } else if (entry.isFile()) {
        if (entry.name.startsWith("._") || entry.name === ".DS_Store") continue;
        hash.update(`F:${rel}:`);
        try {
          hash.update(readFileSync(full));
        } catch {
          // ignore unreadable special file
        }
        hash.update("\n");
      }
    }
  };
  walk(rootDir);
  return hash.digest("hex").slice(0, 12);
}

function sanitizeSlug(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48) || "target";
}

const TRANSIENT_BUILD_TEXT_RE =
  /(TLS handshake timeout|i\/o timeout|Temporary failure resolving|temporary error|ReadTimeoutError|ConnectTimeoutError|Connection reset|Connection closed by|Broken pipe|kex_exchange_identification|\bunexpected EOF\b|:\s*EOF\b|429 Too Many Requests|502 Bad Gateway|503 Service Unavailable|504 Gateway|Hash Sum mismatch|Could not resolve|Could not connect to|Unable to connect to|Failed to fetch|DeadlineExceeded|timed out|Client\.Timeout exceeded|ETIMEDOUT|ESOCKETTIMEDOUT|ECONNRESET|ECONNREFUSED|ECONNABORTED|ERR_SOCKET_TIMEOUT|EHOSTUNREACH|ENETUNREACH|EAI_AGAIN|ENOTFOUND|npm (?:ERR!|error\b) network)/i;

/**
 * Formats a compact, high-signal Docker/BuildKit failure tail preserving key diagnostic lines
 * (`npm ERR!`, `npm error`, `ERROR:`, transient network errors, `failed to solve`) alongside the trailing build output.
 */
export function formatBuildFailureTail(combined: string, maxChars = 2400): string {
  if (maxChars <= 0) return "";
  const normalized = combined.replace(/\r\n/g, "\n").trim();
  if (!normalized) return "";
  if (normalized.length <= maxChars) return normalized;

  const plainTrunc = () => {
    const prefix = "...[truncated]...\n";
    if (maxChars <= prefix.length) return normalized.slice(-maxChars);
    return `${prefix}${normalized.slice(-(maxChars - prefix.length)).trimStart()}`;
  };

  const lines = normalized.split("\n");
  const diagLines: string[] = [];
  const seen = new Set<string>();
  for (const rawLine of lines) {
    const line = rawLine.trimEnd();
    if (!line.trim()) continue;
    if (
      /(?:\bnpm\s+(?:ERR!|error\b)|^#\d+\s+.*(?:ERROR:|fatal error:)|^ERROR:\s|failed to solve)/i.test(line) ||
      TRANSIENT_BUILD_TEXT_RE.test(line)
    ) {
      if (!seen.has(line)) {
        seen.add(line);
        diagLines.push(line);
      }
    }
  }
  if (diagLines.length === 0) return plainTrunc();

  const header = "[key errors]\n";
  const sep = "\n...[tail]...\n";
  const tailBudget = Math.max(1, Math.floor(maxChars * 0.6));
  const tail = normalized.slice(-tailBudget).trimStart();
  const missingDiag = diagLines.filter((l) => !tail.includes(l));
  if (missingDiag.length === 0) return plainTrunc();

  const diagBudget = maxChars - tail.length - header.length - sep.length;
  if (diagBudget < 40) return plainTrunc();
  // Preserve leading diagnostic lines (e.g. primary `npm ERR! typeerror TypeError: ...`) + trailing lines on line boundaries
  const recentDiag =
    missingDiag.length > 24
      ? [...missingDiag.slice(0, 12), ...missingDiag.slice(-12)]
      : missingDiag;
  const fullDiag = recentDiag.join("\n");
  let diagBlock = fullDiag;
  if (fullDiag.length > diagBudget) {
    const firstLines: string[] = [];
    const lastLines: string[] = [];
    const headCap = Math.floor(diagBudget * 0.45);
    let hUsed = 0;
    let firstIdx = 0;
    while (firstIdx < recentDiag.length) {
      const ln = recentDiag[firstIdx]!;
      const add = ln.length + (firstLines.length > 0 ? 1 : 0);
      if (hUsed + add > headCap) break;
      firstLines.push(ln);
      hUsed += add;
      firstIdx += 1;
    }
    if (firstLines.length === 0 && recentDiag.length > 1 && headCap >= 16) {
      const clippedFirst = `${recentDiag[0]!.slice(0, headCap - 3)}...`;
      firstLines.push(clippedFirst);
      hUsed = clippedFirst.length;
      firstIdx = 1;
    }
    const tailCap = firstLines.length > 0 ? Math.max(0, diagBudget - hUsed - 5) : diagBudget;
    let tUsed = 0;
    let lastIdx = recentDiag.length - 1;
    while (lastIdx >= firstIdx) {
      const ln = recentDiag[lastIdx]!;
      const add = ln.length + (lastLines.length > 0 ? 1 : 0);
      if (tUsed + add > tailCap) break;
      lastLines.unshift(ln);
      tUsed += add;
      lastIdx -= 1;
    }
    if (firstLines.length > 0 && lastLines.length > 0) {
      diagBlock = `${firstLines.join("\n")}\n...\n${lastLines.join("\n")}`;
    } else if (lastLines.length > 0) {
      diagBlock = lastLines.join("\n");
    } else if (firstLines.length > 0) {
      diagBlock = firstLines.join("\n");
    } else {
      diagBlock = recentDiag[0]!.slice(0, diagBudget);
    }
  }
  const out = `${header}${diagBlock}${sep}${tail}`;
  return out.length <= maxChars ? out : out.slice(-maxChars);
}

export function isTransientBuildError(errOrMsg: unknown): boolean {
  const parts: string[] = [errOrMsg instanceof Error ? errOrMsg.message : String(errOrMsg)];
  if (errOrMsg && typeof errOrMsg === "object") {
    const e = errOrMsg as {
      code?: unknown;
      killed?: unknown;
      signal?: unknown;
      stderr?: unknown;
      stdout?: unknown;
    };
    if (e.killed === true || e.signal === "SIGTERM" || e.signal === "SIGKILL") {
      return true;
    }
    if (e.code === 124 || e.code === 137 || e.code === 255) {
      return true;
    }
    if (typeof e.stderr === "string" && e.stderr) parts.push(e.stderr);
    if (typeof e.stdout === "string" && e.stdout) parts.push(e.stdout);
  }
  const msg = parts.join("\n");
  if (TRANSIENT_BUILD_TEXT_RE.test(msg)) {
    return true;
  }
  // BuildKit's truncated summary stderr often omits `Unable to connect` and only shows `apt-get install ... exit code: 100`
  if (/\bapt(?:-get)?\s+(?:update|install)\b/i.test(msg) && /exit code:\s*100\b/i.test(msg)) {
    return true;
  }
  if (/\bapk\s+(?:update|add)\b/i.test(msg) && /exit code:\s*(?:1|2|99)\b/i.test(msg)) {
    return true;
  }
  // Killed SSH / remote timeout wrapper during cold docker compose build (never match generic `Command failed: ssh`)
  if (/docker compose\b.*\bbuild\b/i.test(msg) && /(killed|SIGTERM|exit code:\s*(?:124|137))/i.test(msg)) {
    return true;
  }
  return false;
}

// Serialize remote cold Docker builds (1 at a time) so concurrent legacy builds never saturate
// a remote WSL2 daemon's CPU/RAM/sshd; already-cached target images bypass this lock completely.
let activeRemoteBuilds = 0;
const remoteBuildQueue: Array<() => void> = [];
async function withRemoteBuildSlot<T>(fn: () => Promise<T>): Promise<T> {
  if (activeRemoteBuilds >= 1) {
    await new Promise<void>((resolve) => remoteBuildQueue.push(resolve));
  }
  activeRemoteBuilds += 1;
  try {
    return await fn();
  } finally {
    activeRemoteBuilds = Math.max(0, activeRemoteBuilds - 1);
    const next = remoteBuildQueue.shift();
    if (next) next();
  }
}

// Deduplicate concurrent local cold Docker builds for the same content-addressed challenge image
const localBuildInflight = new Map<string, Promise<void>>();
async function withLocalBuildDedup(key: string, fn: () => Promise<void>): Promise<void> {
  while (localBuildInflight.has(key)) {
    try {
      await localBuildInflight.get(key);
    } catch {
      // Waiter will re-check image cache and retry if previous builder failed
    }
  }
  const p = fn();
  localBuildInflight.set(key, p);
  try {
    await p;
  } finally {
    if (localBuildInflight.get(key) === p) {
      localBuildInflight.delete(key);
    }
  }
}

export function rewriteDockerfilesRecursively(
  rootDir: string,
  mirrorPrefix: string,
  aptMirror = "",
  pipIndexUrl = "",
): void {
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === ".git" || entry.name === "node_modules") continue;
        walk(full);
      } else if (entry.isFile() && /^dockerfile(\..+)?$/i.test(entry.name)) {
        const original = readFileSync(full, "utf8");
        const rewritten = rewriteDockerfileMirrors(original, mirrorPrefix, aptMirror, pipIndexUrl);
        if (rewritten !== original) {
          writeFileSync(full, rewritten, "utf8");
        }
      }
    }
  };
  walk(rootDir);
}

function buildSshBaseArgs(sandbox: SandboxConfig): { args: string[]; target: string } {
  const { host, port, username, privateKeyPath } = sandbox.remoteSsh;
  if (!host || !username) {
    throw new Error("remote_ssh backend requires remoteSsh.host and remoteSsh.username");
  }
  return {
    args: [
      "-i",
      expandHome(privateKeyPath),
      "-p",
      String(port),
      "-o",
      "BatchMode=yes",
      "-o",
      "ConnectTimeout=15",
      "-o",
      "ConnectionAttempts=3",
      "-o",
      "TCPKeepAlive=yes",
      "-o",
      "ServerAliveInterval=15",
      "-o",
      "ServerAliveCountMax=4",
    ],
    target: `${username}@${host}`,
  };
}

const TRANSIENT_SSH_ERR_RE =
  /Connection closed|Connection reset|Connection timed out|kex_exchange_identification|Operation timed out|Broken pipe|exit code 255|code=255/i;

let sshUploadQueue: Promise<unknown> = Promise.resolve();
async function withSshUploadLock<T>(fn: () => Promise<T>): Promise<T> {
  const prev = sshUploadQueue;
  let release!: () => void;
  sshUploadQueue = new Promise<void>((resolve) => {
    release = resolve;
  });
  await prev.catch(() => {});
  try {
    return await fn();
  } finally {
    release();
  }
}

async function runRemoteSsh(
  sandbox: SandboxConfig,
  command: string,
  timeoutMs = 180_000,
  options?: { retryOnlySshTransport?: boolean },
): Promise<string> {
  const ssh = buildSshBaseArgs(sandbox);
  const maxAttempts = 3;
  let lastErr: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const { stdout } = await execFileAsync("ssh", [...ssh.args, ssh.target, command], {
        timeout: timeoutMs,
        maxBuffer: 10 * 1024 * 1024,
      });
      return stdout;
    } catch (err) {
      lastErr = err;
      const msg = err instanceof Error ? err.message : String(err);
      const code = err && typeof err === "object" ? (err as { code?: unknown }).code : undefined;
      const shouldRetry = options?.retryOnlySshTransport
        ? code === 255
        : TRANSIENT_SSH_ERR_RE.test(msg);
      if (attempt < maxAttempts && shouldRetry) {
        await new Promise((r) => setTimeout(r, attempt * 1_500));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

async function runWithTransientRetry<T>(fn: () => Promise<T>, maxAttempts = 3): Promise<T> {
  let lastErr: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      if (attempt < maxAttempts && isTransientBuildError(err)) {
        await new Promise((r) => setTimeout(r, attempt === 1 ? 5_000 : 12_000));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

export function buildTcpReadinessCmd(
  networkName: string,
  projectName: string,
  host: string | undefined,
  port: number | undefined,
  probeImage: string,
  waitSec = 35,
): string {
  if (!host || !port) {
    return "sleep 2";
  }
  const safeHost = host.replace(/'/g, "");
  // Keep pyProbe free of single quotes and wrap it in single quotes so POSIX sh/dash never splits nested quotes
  const pyProbe =
    `import socket,sys,time; end=time.time()+${waitSec}; h=sys.argv[1]; p=int(sys.argv[2]); ` +
    `exec("while time.time()<end:\\n try:\\n  s=socket.create_connection((h,p),1.0); s.close(); sys.exit(0)\\n except Exception:\\n  time.sleep(0.5)\\nsys.exit(0)")`;
  // Poll TCP readiness on the isolated network using the already-present ctf-base image;
  // pause briefly (1.5s) first so multi-container backends (e.g. nginx behind rcache) bind before the probe connects.
  return (
    `sleep 1.5; ` +
    `if docker image inspect '${probeImage}' >/dev/null 2>&1; then ` +
    `docker run --rm --network '${networkName}' '${probeImage}' python3 -c '${pyProbe}' '${safeHost}' '${port}' >/dev/null 2>&1 || true; ` +
    `else sleep 3; fi; ` +
    `exited=$(docker compose -p '${projectName}' ps --status exited -q 2>/dev/null || true); ` +
    `if [ -n "$exited" ] && [ -z "$(docker compose -p '${projectName}' ps --status running -q 2>/dev/null || true)" ]; then ` +
    `docker compose -p '${projectName}' logs --tail=30 2>&1 || true; exit 1; fi`
  );
}

async function uploadDirOverSsh(
  sandbox: SandboxConfig,
  localDir: string,
  remoteDir: string,
): Promise<void> {
  const ssh = buildSshBaseArgs(sandbox);
  const remoteCmd = `mkdir -p '${remoteDir}' && tar -xzf - -C '${remoteDir}'`;
  const maxAttempts = 4;
  const attemptTimeoutMs = 45_000;
  let lastErr: Error | undefined;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      await withSshUploadLock(
        () =>
          new Promise<void>((resolveDone, rejectDone) => {
            let settled = false;
            const timer = setTimeout(() => {
              fail(new Error(`SSH target upload timed out after ${attemptTimeoutMs}ms`));
            }, attemptTimeoutMs);
            timer.unref?.();
            const cleanupTimer = () => clearTimeout(timer);
            const fail = (err: Error) => {
              if (settled) return;
              settled = true;
              cleanupTimer();
              try {
                tarProc.kill("SIGKILL");
              } catch {
                // ignore
              }
              try {
                sshProc.kill("SIGKILL");
              } catch {
                // ignore
              }
              rejectDone(err);
            };
            const succeed = () => {
              if (settled) return;
              settled = true;
              cleanupTimer();
              resolveDone();
            };

            // Strip macOS AppleDouble (`._*`) & extended attributes and gzip-compress over SSH
            const tarArgs = [
              ...(process.platform === "darwin" ? ["--no-xattrs", "--no-mac-metadata"] : []),
              "--exclude=._*",
              "--exclude=.DS_Store",
              "-C",
              localDir,
              "-czf",
              "-",
              ".",
            ];
            const tarProc = spawn("tar", tarArgs, {
              stdio: ["ignore", "pipe", "pipe"],
              env: { ...process.env, COPYFILE_DISABLE: "1" },
            });
            const sshProc = spawn("ssh", [...ssh.args, ssh.target, remoteCmd], {
              stdio: ["pipe", "pipe", "pipe"],
            });
            let stderr = "";
            tarProc.stderr.on("data", (d) => {
              stderr += String(d);
            });
            sshProc.stderr.on("data", (d) => {
              stderr += String(d);
            });
            // Guard pipe endpoints against unhandled EPIPE socket errors when ssh exits early
            sshProc.stdin.on("error", () => {});
            tarProc.stdout.on("error", () => {});
            tarProc.stdout.pipe(sshProc.stdin);
            tarProc.on("error", fail);
            sshProc.on("error", fail);
            sshProc.on("close", (code) => {
              if (code === 0) succeed();
              else fail(new Error(`SSH target upload failed (code=${code}): ${stderr.trim()}`));
            });
          }),
      );
      return;
    } catch (err) {
      lastErr = err instanceof Error ? err : new Error(String(err));
      if (attempt < maxAttempts) {
        const backoffMs = Math.min(8_000, 1_500 * Math.pow(2, attempt - 1));
        await new Promise((r) => setTimeout(r, backoffMs));
      }
    }
  }
  throw lastErr ?? new Error("SSH target upload failed");
}

export interface StartIsolatedComposeTargetOptions {
  jobId: string;
  taskDir: string;
  composeFile: string;
  /** Optional stable challenge slug used for content-addressed target image caching */
  challengeSlug?: string;
  host?: string;
  port?: number;
  url?: string;
  extraAliases?: string[];
  excludeTopDirs?: string[];
  sandboxConfig?: SandboxConfig;
}

/**
 * Starts an isolated per-job Docker Compose target (on either local Docker or remote SSH Docker)
 * attached to a dedicated `--internal` network so solver containers can reach the target without internet access.
 *
 * Features:
 * - Build-context-aware staging (preserves build contexts inside `metadata/` or `solution/` when declared by compose)
 * - Content-addressed per-challenge target image caching (`ctf-target/<slug>:<svc>-<hash>`) with `flock` lock
 * - Transient mirror/registry error retry with backoff
 * - Real TCP readiness polling on the isolated network instead of blind `sleep 2`
 */
export async function startIsolatedComposeTarget(
  opts: StartIsolatedComposeTargetOptions,
): Promise<RunningTargetHandle> {
  const safeJob = opts.jobId.replace(/[^a-z0-9_]/gi, "").toLowerCase();
  const projectName = `ctf_eval_${safeJob}`;
  const networkName = `ctf_net_${safeJob}`;

  const env: Record<string, string> = {};
  if (opts.host) env.TARGET_HOST = opts.host;
  if (opts.port) env.TARGET_PORT = String(opts.port);
  if (opts.url) env.TARGET_URL = opts.url;

  const targetStageDir = mkdtempSync(join(tmpdir(), `ctf-target-${safeJob}-`));
  const resolvedTaskDir = resolve(opts.taskDir);
  const resolvedComposeFile = resolve(opts.composeFile);
  const composeRelPath = relative(resolvedTaskDir, resolvedComposeFile).split("\\").join("/");
  const stagedComposePath = join(targetStageDir, composeRelPath);
  const excluded = new Set(
    opts.excludeTopDirs ?? ["solution", "solutions", "metadata", ".git"],
  );

  // Determine any required paths (compose file itself + declared service build contexts)
  // that must NOT be excluded when building the server target container.
  const rawComposeYaml = readFileSync(resolvedComposeFile, "utf8");
  const requiredPaths = [
    dirname(resolvedComposeFile),
    ...extractComposeBuildContexts(rawComposeYaml, dirname(resolvedComposeFile)),
  ];

  const isRequiredForTargetBuild = (absSrc: string): boolean => {
    const normSrc = resolve(absSrc);
    for (const req of requiredPaths) {
      if (normSrc === req || normSrc.startsWith(`${req}/`) || req.startsWith(`${normSrc}/`)) {
        return true;
      }
    }
    return false;
  };

  try {
    cpSync(resolvedTaskDir, targetStageDir, {
      recursive: true,
      filter: (src) => {
        const base = src.split(/[\\/]/).pop() ?? "";
        if (base.startsWith("._") || base === ".DS_Store") return false;
        const rel = relative(resolvedTaskDir, src);
        if (!rel) return true;
        const top = rel.split(/[\\/]/)[0] ?? "";
        if (!excluded.has(top)) return true;
        if (top === ".git") return false;
        // Allow excluded top-level dirs ONLY along paths explicitly required by compose file / build contexts
        // (and never copy metadata/metadata.json itself if not needed)
        if (rel.endsWith("metadata.json")) return false;
        return isRequiredForTargetBuild(src);
      },
    });

    const mirrorPrefix = opts.sandboxConfig?.targetImageMirrorPrefix ?? "";
    const aptMirror = opts.sandboxConfig?.targetAptMirror ?? "";
    const pipIndexUrl = opts.sandboxConfig?.targetPipIndexUrl ?? "";
    const slug = sanitizeSlug(opts.challengeSlug ?? resolvedTaskDir.split(/[\\/]/).pop() ?? safeJob);
    const cacheImagePrefix = `ctf-target/${slug}`;
    // Hash original untouched challenge build files + target platform BEFORE injecting mirror/APT wrappers
    // so improving mirror/APT resilience scripts never invalidates already-built target images!
    const contentHash = hashDirectoryContents(
      targetStageDir,
      `${opts.sandboxConfig?.platform ?? "linux/amd64"}`,
    );
    rewriteDockerfilesRecursively(targetStageDir, mirrorPrefix, aptMirror, pipIndexUrl);

    const isolatedYaml = isolateComposeYaml(
      readFileSync(stagedComposePath, "utf8"),
      networkName,
      opts.extraAliases,
      {
        cacheImagePrefix,
        cacheHash: contentHash,
        composeDir: dirname(stagedComposePath),
        mirrorPrefix,
      },
    );
    writeFileSync(stagedComposePath, isolatedYaml, "utf8");

    const { builtImages, hasHostVolumesOrEnvFile } = listComposeServiceImages(isolatedYaml);
    const probeImage = opts.sandboxConfig?.images?.["ctf-base"] ?? "claptheflag/ctf-base:latest";
    const tcpWaitCmd = buildTcpReadinessCmd(
      networkName,
      projectName,
      opts.host,
      opts.port,
      probeImage,
      35,
    );

    const sandboxCfg = opts.sandboxConfig;
    if (sandboxCfg?.backend === "remote_ssh") {
      const remoteDir = `/tmp/claptheflag-targets/${safeJob}`;
      const buildLog = `/tmp/claptheflag-build-${safeJob}.log`;
      const cleanupRemote = async () => {
        try {
          await runRemoteSsh(
            sandboxCfg,
            `docker compose -p '${projectName}' -f '${remoteDir}/${composeRelPath}' down -v --remove-orphans >/dev/null 2>&1 || true; ` +
              `docker network rm '${networkName}' >/dev/null 2>&1 || true; ` +
              `rm -rf '${remoteDir}' '${buildLog}'`,
            60_000,
          );
        } catch {
          // ignore cleanup errors
        }
      };

      // Check if all content-addressed target images are already cached on remote Docker daemon!
      let cacheHit = false;
      if (builtImages.length > 0 && !hasHostVolumesOrEnvFile) {
        try {
          const inspectArgs = builtImages.map((img) => `'${img}'`).join(" ");
          await runRemoteSsh(
            sandboxCfg,
            `docker image inspect ${inspectArgs} >/dev/null 2>&1`,
            15_000,
          );
          cacheHit = true;
        } catch {
          cacheHit = false;
        }
      }

      if (cacheHit) {
        // Cache HIT: upload ONLY the tiny isolated compose YAML and launch immediately (--no-build)!
        const composeOnlyDir = mkdtempSync(join(tmpdir(), `ctf-compose-${safeJob}-`));
        try {
          const composeSubDir = dirname(join(composeOnlyDir, composeRelPath));
          if (!existsSync(composeSubDir)) {
            mkdirSync(composeSubDir, { recursive: true });
          }
          writeFileSync(join(composeOnlyDir, composeRelPath), isolatedYaml, "utf8");
          await uploadDirOverSsh(sandboxCfg, composeOnlyDir, remoteDir);
        } finally {
          rmSync(composeOnlyDir, { recursive: true, force: true });
        }
        rmSync(targetStageDir, { recursive: true, force: true });

        try {
          await runWithTransientRetry(
            () =>
              runRemoteSsh(
                sandboxCfg,
                `(docker network inspect '${networkName}' >/dev/null 2>&1 || docker network create --internal '${networkName}' >/dev/null) && ` +
                  `docker compose -p '${projectName}' -f '${remoteDir}/${composeRelPath}' up -d --no-build --force-recreate && ` +
                  tcpWaitCmd,
                90_000,
              ),
            3,
          );
        } catch (err) {
          await cleanupRemote();
          throw err;
        }
      } else {
        // Cache MISS: upload full build context, build under a per-hash flock with retry, then start!
        await uploadDirOverSsh(sandboxCfg, targetStageDir, remoteDir);
        rmSync(targetStageDir, { recursive: true, force: true });
        const lockFile = `/tmp/claptheflag-build-${slug}-${contentHash}.lock`;
        const inspectCheck =
          builtImages.length > 0
            ? `docker image inspect ${builtImages.map((img) => `'${img}'`).join(" ")} >/dev/null 2>&1 || `
            : "";

        try {
          // Release `withRemoteBuildSlot` across retry backoff so a failing/timed-out cold build
          // never head-of-line blocks fast sibling builds behind it.
          // Redirect BuildKit plain output into a remote log file and dump its last 160 lines to stderr on failure
          // so Compose/Buildx stdout step diagnostics (e.g. `npm ERR!`) are never lost by execFile error formatting.
          const runRemoteBuild = async (): Promise<void> => {
            try {
              await runRemoteSsh(
                sandboxCfg,
                `flock -w 660 '${lockFile}' sh -c "${inspectCheck}( rm -f '${buildLog}'; timeout -k 15 660 env DOCKER_BUILDKIT=1 BUILDKIT_PROGRESS=plain docker compose --progress=plain -p '${projectName}' -f '${remoteDir}/${composeRelPath.replace(/[\\"$`']/g, "")}' build >'${buildLog}' 2>&1; rc=\\$?; if [ \\$rc -ne 0 ]; then tail -n 160 '${buildLog}' | tail -c 65536 >&2; rm -f '${buildLog}'; exit \\$rc; fi; rm -f '${buildLog}' )"`,
                720_000,
                { retryOnlySshTransport: true },
              );
            } catch (err) {
              if (err && typeof err === "object") {
                const e = err as Error & {
                  code?: unknown;
                  killed?: unknown;
                  signal?: unknown;
                  stdout?: unknown;
                  stderr?: unknown;
                };
                const combined = [
                  typeof e.stderr === "string" ? e.stderr : "",
                  typeof e.stdout === "string" ? e.stdout : "",
                ]
                  .filter(Boolean)
                  .join("\n");
                const tail = formatBuildFailureTail(combined, 2400);
                if (tail) {
                  const baseMsg =
                    (e.message ?? String(err)).split("\n", 1)[0] ?? "Remote docker compose build failed";
                  const enriched = new Error(`${baseMsg}\n${tail}`) as Error & {
                    code?: unknown;
                    killed?: unknown;
                    signal?: unknown;
                    stdout?: unknown;
                    stderr?: unknown;
                  };
                  enriched.code = e.code;
                  enriched.killed = e.killed;
                  enriched.signal = e.signal;
                  enriched.stdout = e.stdout;
                  enriched.stderr = e.stderr;
                  throw enriched;
                }
              }
              throw err;
            }
          };
          await runWithTransientRetry(
            () => withRemoteBuildSlot(runRemoteBuild),
            3,
          );
          await runWithTransientRetry(
            () =>
              runRemoteSsh(
                sandboxCfg,
                `(docker network inspect '${networkName}' >/dev/null 2>&1 || docker network create --internal '${networkName}' >/dev/null) && ` +
                  `docker compose -p '${projectName}' -f '${remoteDir}/${composeRelPath}' up -d --no-build --force-recreate && ` +
                  tcpWaitCmd,
                90_000,
              ),
            3,
          );
        } catch (err) {
          await cleanupRemote();
          throw err;
        }
      }

      return {
        networkName,
        host: opts.host,
        port: opts.port,
        url: opts.url,
        env,
        cleanup: cleanupRemote,
      };
    }

    // Local Docker execution path (with deduplicated image build cache, TCP readiness wait, and fail-safe cleanup)
    const cleanupLocal = async () => {
      try {
        await execFileAsync("docker", [
          "compose",
          "-p",
          projectName,
          "-f",
          stagedComposePath,
          "down",
          "-v",
          "--remove-orphans",
        ]);
      } catch {
        // ignore
      }
      try {
        await execFileAsync("docker", ["network", "rm", networkName]);
      } catch {
        // ignore
      }
      rmSync(targetStageDir, { recursive: true, force: true });
    };

    const isLocalCacheHit = async (): Promise<boolean> => {
      if (builtImages.length === 0) return false;
      try {
        await execFileAsync("docker", ["image", "inspect", ...builtImages]);
        return true;
      } catch {
        return false;
      }
    };

    try {
      if (!(await isLocalCacheHit())) {
        await withLocalBuildDedup(`${slug}-${contentHash}`, async () => {
          if (await isLocalCacheHit()) return;
          await runWithTransientRetry(
            () =>
              execFileAsync("docker", ["compose", "-p", projectName, "-f", stagedComposePath, "build"], {
                timeout: 480_000,
                env: { ...process.env, DOCKER_BUILDKIT: "1" },
              }),
            3,
          );
        });
      }

      await execFileAsync("docker", ["network", "create", "--internal", networkName]);
      await execFileAsync("docker", [
        "compose",
        "-p",
        projectName,
        "-f",
        stagedComposePath,
        "up",
        "-d",
        "--no-build",
        "--force-recreate",
      ]);
      await execFileAsync("sh", ["-c", tcpWaitCmd], { timeout: 60_000 });
    } catch (err) {
      await cleanupLocal();
      throw err;
    }

    return {
      networkName,
      host: opts.host,
      port: opts.port,
      url: opts.url,
      env,
      cleanup: cleanupLocal,
    };
  } catch (err) {
    rmSync(targetStageDir, { recursive: true, force: true });
    throw err;
  }
}

export interface StartIsolatedDockerfileTargetOptions {
  jobId: string;
  taskDir: string;
  dockerfilePath: string;
  serviceName: string;
  challengeSlug?: string;
  host?: string;
  port?: number;
  url?: string;
  extraAliases?: string[];
  sandboxConfig?: SandboxConfig;
}

/**
 * Starts an isolated target container for benchmarks that ship a standalone `Dockerfile`
 * without a `docker-compose.yml` by synthesizing a minimal compose manifest in a temp directory
 * and delegating to `startIsolatedComposeTarget()` (reusing mirror rewriting, caching, and TCP polling).
 */
export async function startIsolatedDockerfileTarget(
  opts: StartIsolatedDockerfileTargetOptions,
): Promise<RunningTargetHandle> {
  const synthDir = mkdtempSync(join(tmpdir(), `ctf-df-synth-${opts.jobId.replace(/[^a-z0-9_]/gi, "")}-`));
  try {
    const buildDir = dirname(resolve(opts.dockerfilePath));
    const dockerfileName = relative(buildDir, resolve(opts.dockerfilePath)).split("\\").join("/");
    const EXCLUDED_BUILD_DIRS = new Set([".git", "metadata", "solution", "solutions", "htb", "writeup"]);
    cpSync(buildDir, join(synthDir, "build_ctx"), {
      recursive: true,
      filter: (src) => {
        const base = src.split(/[\\/]/).pop() ?? "";
        if (base.startsWith("._") || base === ".DS_Store") return false;
        if (EXCLUDED_BUILD_DIRS.has(base)) return false;
        return !src.endsWith("metadata.json");
      },
    });
    const safeSvc = opts.serviceName.toLowerCase().replace(/[^a-z0-9_-]/g, "_") || "target";
    const aliases = new Set<string>([safeSvc]);
    if (opts.host && opts.host !== "localhost" && opts.host !== "127.0.0.1") {
      aliases.add(opts.host);
    }
    const synthCompose = stringifyYaml({
      services: {
        [safeSvc]: {
          build: {
            context: "./build_ctx",
            dockerfile: dockerfileName,
          },
        },
      },
    });
    const synthComposePath = join(synthDir, "compose.yml");
    writeFileSync(synthComposePath, synthCompose, "utf8");

    const handle = await startIsolatedComposeTarget({
      jobId: opts.jobId,
      taskDir: synthDir,
      composeFile: synthComposePath,
      challengeSlug: opts.challengeSlug ?? safeSvc,
      host: opts.host ?? safeSvc,
      port: opts.port,
      url: opts.url,
      extraAliases: [...aliases, ...(opts.extraAliases ?? [])],
      excludeTopDirs: [".git"],
      sandboxConfig: opts.sandboxConfig,
    });
    const origCleanup = handle.cleanup;
    return {
      ...handle,
      cleanup: async () => {
        await origCleanup();
        rmSync(synthDir, { recursive: true, force: true });
      },
    };
  } catch (err) {
    rmSync(synthDir, { recursive: true, force: true });
    throw err;
  }
}
