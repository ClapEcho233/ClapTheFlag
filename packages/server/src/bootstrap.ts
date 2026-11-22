import { existsSync } from "node:fs";
import { resolve } from "node:path";
import {
  ClapEventBus,
  createRepositories,
  loadAppConfig,
  openDatabase,
  type CommanderMode,
} from "@claptheflag/core";
import {
  CommanderRuntime,
  createDockerSandboxProvider,
  FleetController,
  ModelPool,
  openOptionalCveKb,
} from "@claptheflag/orchestrator";
import { createClapServer, type ClapServerHandle } from "./server.js";

export interface StartClapServerOptions {
  repoRoot: string;
  host?: string;
  port?: number;
  staticDir?: string;
  commanderMode?: CommanderMode;
  logger?: boolean;
}

export interface RunningClapServer extends ClapServerHandle {
  url: string;
  host: string;
  port: number;
  shutdown(): Promise<void>;
}

export async function startClapServer(opts: StartClapServerOptions): Promise<RunningClapServer> {
  const repoRoot = resolve(opts.repoRoot);
  const appConfig = loadAppConfig(repoRoot);
  const host = opts.host ?? appConfig.serverHost;
  const port = opts.port ?? appConfig.serverPort;

  const db = openDatabase(appConfig.dbPath);
  const repos = createRepositories(db);
  const eventBus = new ClapEventBus();
  const cveKb = openOptionalCveKb(appConfig.cveDbPath);
  const sandboxProvider = createDockerSandboxProvider(appConfig.sandbox);
  const modelPool = await ModelPool.create(appConfig.models);

  const fleet = new FleetController({
    repoRoot,
    appConfig,
    repos,
    eventBus,
    sandboxProvider,
    modelPool,
    cveKb,
  });

  const commander = new CommanderRuntime({
    fleet,
    initialMode: opts.commanderMode ?? "autonomous",
    patrolEnabled: true,
  });

  const defaultStaticDir = resolve(repoRoot, "apps/dashboard/dist");
  const staticDir = opts.staticDir
    ? resolve(repoRoot, opts.staticDir)
    : existsSync(defaultStaticDir)
      ? defaultStaticDir
      : undefined;

  const handle = await createClapServer({
    fleet,
    commander,
    staticDir,
    logger: opts.logger,
  });

  await handle.app.listen({ host, port });
  const addr = handle.app.server.address();
  const boundPort = typeof addr === "object" && addr ? addr.port : port;
  const url = `http://${host}:${boundPort}`;

  let closed = false;
  const shutdown = async () => {
    if (closed) return;
    closed = true;
    commander.dispose();
    fleet.dispose();
    await handle.close();
    cveKb?.close();
    db.close();
  };

  return {
    ...handle,
    url,
    host,
    port: boundPort,
    shutdown,
  };
}
