# ClapTheFlag

Autonomous **Jeopardy CTF Agent** framework and evaluation platform built on [`@earendil-works/pi-coding-agent`](https://pi.dev) (`pi-agent`).

See [DESIGN.md](./DESIGN.md) for the complete architecture specification.

## Key Capabilities

- **Pi-Native Execution Core**: Reuses `@earendil-works/pi-coding-agent` SDK (`createAgentSession`), `@earendil-works/pi-ai` cross-provider routing, and `SessionManager` tree branching without reinventing a single-agent loop.
- **Dedicated Memory Agent (`packages/memory`)**: Read/write-separated curator with programmatic citation validation, dual-tier living brief + SQLite evidence ledger, `ask_memory` active lookup, and anti-contagion isolation across Racing workers and tree rollbacks.
- **Defense-in-Depth Anti-AI Guardrails (`packages/pi-extensions`)**: Lossless invisible-character escaping, per-turn randomized nonce boundaries, dual-stage prompt-injection detection, command hallucination preflight, honeypot flag provenance gate, and automatic Session Tree tainted-branch rollback.
- **CVE-Only Hybrid Vector KB (`packages/cve-kb`)**: Embedded single-file SQLite (`sqlite-vec` + FTS5 RRF) for high-precision known component CVE recall.
- **Dual Solving Modes (`progressive` / `racing`)**: Switchable progressive escalation and heterogeneous multi-model parallel racing.
- **Local Mac + Remote x86_64 Linux Sandboxes (`packages/sandbox`)**: Host-side Pi SDK (API keys never enter containers) + Dockerode over local socket or remote SSH/TLS with layered `linux/amd64` images.
- **Eval-First & Commander Dashboard**: First-class Cybench and NYU CTF Bench adapters, React + Vite live dashboard, and an embedded Commander Agent with switchable `autonomous` / `approval` modes.

## Quick Start

```bash
cp .env.example .env
cp config/models.example.yaml config/models.yaml
cp config/sandbox.example.yaml config/sandbox.yaml

pnpm install
pnpm typecheck
pnpm build
pnpm test
```
