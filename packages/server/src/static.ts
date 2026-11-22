import { existsSync, readFileSync, statSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import type { FastifyInstance } from "fastify";

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".ico": "image/x-icon",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

/**
 * Serves built Vite SPA assets safely without extra plugin dependencies.
 * Falls back to `index.html` for non-API/non-WS client-side routes.
 */
export function registerDashboardStatic(app: FastifyInstance, staticDir?: string): void {
  if (!staticDir) return;
  const absRoot = resolve(staticDir);
  if (!existsSync(absRoot)) return;
  const indexHtmlPath = join(absRoot, "index.html");
  if (!existsSync(indexHtmlPath)) return;

  app.setNotFoundHandler((req, reply) => {
    const urlPath = (req.url || "/").split("?")[0] ?? "/";
    if (urlPath.startsWith("/api/") || urlPath === "/api" || urlPath.startsWith("/ws")) {
      return reply.code(404).send({ error: `Route ${req.method} ${urlPath} not found` });
    }
    if (req.method !== "GET" && req.method !== "HEAD") {
      return reply.code(404).send({ error: "Not found" });
    }

    const rel = urlPath.replace(/^\/+/, "");
    const candidate = resolve(absRoot, rel || "index.html");
    const safeInsideRoot = candidate === absRoot || candidate.startsWith(`${absRoot}/`);

    const fileToServe =
      safeInsideRoot && existsSync(candidate) && statSync(candidate).isFile()
        ? candidate
        : indexHtmlPath;

    const ext = extname(fileToServe).toLowerCase();
    const mime = MIME_TYPES[ext] ?? "application/octet-stream";
    const buf = readFileSync(fileToServe);
    return reply.type(mime).send(buf);
  });
}
