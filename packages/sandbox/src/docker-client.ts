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

/**
 * HTTP Agent that tunnels Docker Engine API calls over an SSH streamlocal forward
 * to a remote Linux host's `/var/run/docker.sock`.
 */
class SshDockerAgent extends http.Agent {
  private readonly sshConfig: {
    host: string;
    port: number;
    username: string;
    privateKey: Buffer;
    remoteSocketPath: string;
  };

  constructor(cfg: {
    host: string;
    port: number;
    username: string;
    privateKeyPath: string;
    remoteSocketPath: string;
  }) {
    super({ keepAlive: false });
    this.sshConfig = {
      host: cfg.host,
      port: cfg.port,
      username: cfg.username,
      privateKey: readFileSync(expandHome(cfg.privateKeyPath)),
      remoteSocketPath: cfg.remoteSocketPath,
    };
  }

  // @ts-expect-error dockerode/modem passes callback-style createConnection
  override createConnection(
    _options: http.ClientRequestArgs,
    callback: (err: Error | null, stream?: any) => void,
  ): void {
    const conn = new SshClient();
    conn
      .on("ready", () => {
        conn.openssh_forwardOutStreamLocal(
          this.sshConfig.remoteSocketPath,
          (err, stream) => {
            if (err) {
              conn.end();
              callback(err);
              return;
            }
            stream.on("close", () => conn.end());
            callback(null, stream);
          },
        );
      })
      .on("error", (err) => {
        callback(err);
      })
      .connect({
        host: this.sshConfig.host,
        port: this.sshConfig.port,
        username: this.sshConfig.username,
        privateKey: this.sshConfig.privateKey,
      });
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
