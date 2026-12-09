import { existsSync, readFileSync } from "node:fs";
import http from "node:http";
import { homedir } from "node:os";
import { join } from "node:path";
import Docker from "dockerode";
import { Client as SshClient } from "ssh2";
import type { SandboxConfig } from "@claptheflag/core";

function expandHome(p: string): string {
  if (p.startsWith("~/")) {
    return join(homedir(), p.slice(2));
  }
  return p;
}

export function resolveLocalDockerSocket(configuredPath: string): string {
  const candidates = [
    configuredPath,
    "/var/run/docker.sock",
    join(homedir(), ".orbstack/run/docker.sock"),
    join(homedir(), ".docker/run/docker.sock"),
  ];
  for (const c of candidates) {
    if (c && existsSync(c)) return c;
  }
  return configuredPath || "/var/run/docker.sock";
}

export interface SshDockerAgentConfig {
  host: string;
  port: number;
  username: string;
  privateKeyPath?: string;
  privateKey?: Buffer;
  remoteSocketPath: string;
  /** Idle teardown timeout in ms when zero channels are active (default: 45_000) */
  idleTimeoutMs?: number;
  /** Optional SSH client factory (primarily for deterministic unit testing) */
  createClient?: () => SshClient;
}

interface InternalSocketHandle {
  setNoDelay?: (noDelay?: boolean) => void;
  setKeepAlive?: (enable?: boolean, initialDelay?: number) => void;
  ref?: () => void;
  unref?: () => void;
}

/**
 * HTTP Agent that tunnels Docker Engine API calls over a **persistent multiplexed**
 * SSH connection (`openssh_forwardOutStreamLocal`), avoiding a full TCP + Ed25519
 * handshake on every Docker API call.
 *
 * Automatically reconnects on broken links, retries once on stale channels, and
 * unrefs its underlying TCP socket + idle timer when zero channels are active so
 * Node.js CLI commands exit promptly.
 */
export class SshDockerAgent extends http.Agent {
  private readonly sshConfig: {
    host: string;
    port: number;
    username: string;
    privateKey: Buffer;
    remoteSocketPath: string;
  };
  private readonly idleTimeoutMs: number;
  private readonly createClientFn: () => SshClient;

  private conn: SshClient | null = null;
  private connectingClient: SshClient | null = null;
  private connectPromise: Promise<SshClient> | null = null;
  private readonly channelsByConn = new WeakMap<SshClient, Set<object>>();
  private idleTimer: NodeJS.Timeout | null = null;
  private destroyedAgent = false;

  constructor(cfg: SshDockerAgentConfig) {
    super({ keepAlive: false });
    const privateKey =
      cfg.privateKey ??
      (cfg.privateKeyPath ? readFileSync(expandHome(cfg.privateKeyPath)) : Buffer.alloc(0));
    this.sshConfig = {
      host: cfg.host,
      port: cfg.port,
      username: cfg.username,
      privateKey,
      remoteSocketPath: cfg.remoteSocketPath,
    };
    this.idleTimeoutMs = cfg.idleTimeoutMs ?? 45_000;
    this.createClientFn = cfg.createClient ?? (() => new SshClient());
  }

  private getUnderlyingSocket(conn: SshClient | null): InternalSocketHandle | undefined {
    if (!conn) return undefined;
    return (conn as unknown as { _sock?: InternalSocketHandle })._sock;
  }

  private clearIdleTimer(): void {
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
  }

  private getActiveChannelCount(target: SshClient | null = this.conn): number {
    if (!target) return 0;
    return this.channelsByConn.get(target)?.size ?? 0;
  }

  private scheduleIdleClose(): void {
    this.clearIdleTimer();
    if (this.getActiveChannelCount() > 0 || !this.conn || this.idleTimeoutMs <= 0) return;
    const sock = this.getUnderlyingSocket(this.conn);
    sock?.unref?.();
    const targetConn = this.conn;
    this.idleTimer = setTimeout(() => {
      this.idleTimer = null;
      if (this.getActiveChannelCount(targetConn) === 0 && this.conn === targetConn) {
        this.invalidateConnection(targetConn);
        try {
          targetConn.end();
        } catch {
          // ignore
        }
      }
    }, this.idleTimeoutMs);
    this.idleTimer.unref?.();
  }

  private teardownClient(target: SshClient | null): void {
    if (!target) return;
    this.channelsByConn.get(target)?.clear();
    try {
      target.end();
    } catch {
      // ignore
    }
    try {
      (target as unknown as { destroy?: () => void }).destroy?.();
    } catch {
      // ignore
    }
    try {
      // Force immediate underlying socket teardown so ssh2 clears its ref'd keepalive interval (`katimer`)!
      (this.getUnderlyingSocket(target) as { destroy?: () => void } | undefined)?.destroy?.();
    } catch {
      // ignore
    }
  }

  private invalidateConnection(target: SshClient): void {
    this.channelsByConn.get(target)?.clear();
    if (this.conn === target) {
      this.conn = null;
    }
    if (this.connectingClient === target) {
      this.connectingClient = null;
    }
    this.clearIdleTimer();
  }

  private ensureConnected(): Promise<SshClient> {
    if (this.destroyedAgent) {
      return Promise.reject(new Error("SshDockerAgent has been destroyed"));
    }
    if (this.conn) {
      return Promise.resolve(this.conn);
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }

    const promise = new Promise<SshClient>((resolve, reject) => {
      const client = this.createClientFn();
      this.connectingClient = client;
      let settled = false;

      const onDrop = () => {
        this.invalidateConnection(client);
        if (this.connectPromise === promise) {
          this.connectPromise = null;
        }
      };

      client.once("ready", () => {
        settled = true;
        if (this.connectingClient === client) {
          this.connectingClient = null;
        }
        if (this.connectPromise === promise) {
          this.connectPromise = null;
        }
        if (this.destroyedAgent) {
          this.teardownClient(client);
          reject(new Error("SshDockerAgent has been destroyed"));
          return;
        }
        this.conn = client;
        const sock = this.getUnderlyingSocket(client);
        sock?.setNoDelay?.(true);
        sock?.setKeepAlive?.(true, 15_000);
        if (this.getActiveChannelCount(client) === 0) {
          this.scheduleIdleClose();
        }
        resolve(client);
      });

      client.on("error", (err) => {
        onDrop();
        if (!settled) {
          settled = true;
          reject(err);
        }
      });

      client.on("close", () => {
        onDrop();
        if (!settled) {
          settled = true;
          reject(new Error("SSH connection closed before ready"));
        }
      });

      client.on("end", () => {
        onDrop();
      });

      try {
        client.connect({
          host: this.sshConfig.host,
          port: this.sshConfig.port,
          username: this.sshConfig.username,
          privateKey: this.sshConfig.privateKey,
          readyTimeout: 20_000,
          keepaliveInterval: 15_000,
          keepaliveCountMax: 3,
        });
      } catch (err) {
        onDrop();
        if (!settled) {
          settled = true;
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      }
    });

    this.connectPromise = promise;
    return promise;
  }

  private openChannel(attempt: number, callback: (err: Error | null, stream?: any) => void): void {
    this.ensureConnected()
      .then((conn) => {
        if (this.destroyedAgent) {
          this.teardownClient(conn);
          callback(new Error("SshDockerAgent has been destroyed"));
          return;
        }
        let connChannels = this.channelsByConn.get(conn);
        if (!connChannels) {
          connChannels = new Set<object>();
          this.channelsByConn.set(conn, connChannels);
        }
        const token = {};
        connChannels.add(token);
        this.clearIdleTimer();
        this.getUnderlyingSocket(conn)?.ref?.();

        let channelDone = false;
        const releaseChannel = () => {
          if (channelDone) return;
          channelDone = true;
          this.channelsByConn.get(conn)?.delete(token);
          if (this.conn === conn && this.getActiveChannelCount(conn) === 0) {
            this.scheduleIdleClose();
          }
        };

        const handleOpenFailure = (err: Error) => {
          releaseChannel();
          this.invalidateConnection(conn);
          try {
            conn.end();
          } catch {
            // ignore
          }
          if (attempt === 0 && !this.destroyedAgent) {
            this.openChannel(1, callback);
            return;
          }
          callback(err);
        };

        let openSettled = false;
        const openTimer = setTimeout(() => {
          if (openSettled) return;
          openSettled = true;
          handleOpenFailure(new Error("Timed out opening SSH streamlocal channel after 15s"));
        }, 15_000);
        openTimer.unref?.();

        try {
          conn.openssh_forwardOutStreamLocal(
            this.sshConfig.remoteSocketPath,
            (err, stream) => {
              if (openSettled) {
                try {
                  stream?.destroy?.();
                } catch {
                  // ignore
                }
                return;
              }
              openSettled = true;
              clearTimeout(openTimer);
              if (err || !stream) {
                handleOpenFailure(err ?? new Error("Failed to open SSH streamlocal channel"));
                return;
              }
              let sawEnd = false;
              let sawFinish = false;
              const checkHalfClosed = () => {
                if (sawEnd && sawFinish) releaseChannel();
              };
              stream.once("close", releaseChannel);
              stream.once("end", () => {
                sawEnd = true;
                checkHalfClosed();
              });
              stream.once("finish", () => {
                sawFinish = true;
                checkHalfClosed();
              });
              stream.on("error", () => releaseChannel());
              // ssh2 Channel.prototype.destroy() does not always emit 'close' on unread streams — release proactively
              const origDestroy = typeof stream.destroy === "function" ? stream.destroy : undefined;
              if (origDestroy) {
                stream.destroy = function (...args: unknown[]) {
                  releaseChannel();
                  return (origDestroy as (...a: unknown[]) => typeof stream).apply(stream, args);
                };
              }
              callback(null, stream);
            },
          );
        } catch (syncErr) {
          if (!openSettled) {
            openSettled = true;
            clearTimeout(openTimer);
            handleOpenFailure(syncErr instanceof Error ? syncErr : new Error(String(syncErr)));
          }
        }
      })
      .catch((err) => {
        callback(err instanceof Error ? err : new Error(String(err)));
      });
  }

  // @ts-expect-error dockerode/modem passes callback-style createConnection
  override createConnection(
    _options: http.ClientRequestArgs,
    callback: (err: Error | null, stream?: any) => void,
  ): void {
    this.openChannel(0, callback);
  }

  override destroy(): void {
    this.destroyedAgent = true;
    this.clearIdleTimer();
    const active = this.conn;
    const connecting = this.connectingClient;
    this.conn = null;
    this.connectingClient = null;
    this.connectPromise = null;
    this.teardownClient(active);
    if (connecting && connecting !== active) {
      this.teardownClient(connecting);
    }
    super.destroy();
  }
}

/** Cleanly destroys any underlying HTTP/SSH agent attached to a dockerode client so CLI commands exit immediately. */
export function closeDockerClient(docker: Docker): void {
  try {
    const modem = (docker as unknown as { modem?: { agent?: { destroy?: () => void } } }).modem;
    modem?.agent?.destroy?.();
  } catch {
    // ignore
  }
}

export function createDockerClient(config: SandboxConfig): Docker {
  if (config.backend === "local") {
    const socketPath = resolveLocalDockerSocket(config.local.dockerSocketPath);
    return new Docker({ socketPath });
  }

  if (config.backend === "remote_tcp") {
    const opts: Docker.DockerOptions = {
      host: config.remoteTcp.host,
      port: config.remoteTcp.port,
      protocol: config.remoteTcp.caPath ? "https" : "http",
    };
    if (config.remoteTcp.caPath) opts.ca = readFileSync(expandHome(config.remoteTcp.caPath));
    if (config.remoteTcp.certPath) opts.cert = readFileSync(expandHome(config.remoteTcp.certPath));
    if (config.remoteTcp.keyPath) opts.key = readFileSync(expandHome(config.remoteTcp.keyPath));
    return new Docker(opts);
  }

  // remote_ssh
  if (!config.remoteSsh.host || !config.remoteSsh.username) {
    throw new Error("remote_ssh backend requires remoteSsh.host and remoteSsh.username");
  }
  const agent = new SshDockerAgent({
    host: config.remoteSsh.host,
    port: config.remoteSsh.port,
    username: config.remoteSsh.username,
    privateKeyPath: config.remoteSsh.privateKeyPath,
    remoteSocketPath: config.remoteSsh.remoteSocketPath,
  });

  // dockerode supports passing an http.Agent via modem options
  return new Docker({
    protocol: "http",
    host: "localhost",
    port: 2375,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    ...( { agent } as any ),
  });
}
