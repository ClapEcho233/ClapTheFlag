import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { startClapServer } from "./bootstrap.js";

function findRepoRoot(startDir: string): string {
  let cur = resolve(startDir);
  for (let i = 0; i < 6; i++) {
    if (existsSync(resolve(cur, "pnpm-workspace.yaml"))) return cur;
    const parent = resolve(cur, "..");
    if (parent === cur) break;
    cur = parent;
  }
  return resolve(startDir);
}

const repoRoot = findRepoRoot(process.env.INIT_CWD || process.cwd());
const envFile = resolve(repoRoot, ".env");
if (existsSync(envFile) && typeof process.loadEnvFile === "function") {
  try {
    process.loadEnvFile(envFile);
  } catch {
    // ignore optional .env load errors
  }
}

const server = await startClapServer({ repoRoot, logger: false });
console.log(`ClapTheFlag Control Plane Server listening on ${server.url}`);
console.log(`WebSocket stream: ws://${server.host}:${server.port}/ws`);

const onSignal = async () => {
  console.log("\nShutting down ClapTheFlag server...");
  await server.shutdown();
  process.exit(0);
};

process.on("SIGINT", onSignal);
process.on("SIGTERM", onSignal);
