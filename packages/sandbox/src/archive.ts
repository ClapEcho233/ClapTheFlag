import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, posix, relative } from "node:path";
import type { Readable } from "node:stream";
import tar from "tar-stream";

/**
 * Packs a host directory into an in-memory tar archive Buffer suitable for Docker putArchive.
 */
export async function packDirectoryToTar(localDir: string): Promise<Buffer> {
  const pack = tar.pack();
  const chunks: Buffer[] = [];

  const done = new Promise<Buffer>((resolve, reject) => {
    pack.on("data", (chunk: unknown) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array));
    });
    pack.on("end", () => resolve(Buffer.concat(chunks)));
    pack.on("error", reject);
  });

  const walk = (dir: string) => {
    const entries = readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = join(dir, entry.name);
      const relPath = relative(localDir, fullPath).split("\\").join("/");
      if (entry.isDirectory()) {
        pack.entry({ name: `${relPath}/`, type: "directory", mode: 0o755 });
        walk(fullPath);
      } else if (entry.isFile()) {
        const st = statSync(fullPath);
        const content = readFileSync(fullPath);
        pack.entry({ name: relPath, type: "file", size: content.length, mode: st.mode & 0o777 }, content);
      }
    }
  };

  walk(localDir);
  pack.finalize();
  return done;
}

/**
 * Packs a single file into a tar archive Buffer with the given basename and file mode.
 */
export async function packSingleFileToTar(fileName: string, content: Buffer, mode = 0o644): Promise<Buffer> {
  const pack = tar.pack();
  const chunks: Buffer[] = [];
  const done = new Promise<Buffer>((resolve, reject) => {
    pack.on("data", (chunk: unknown) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array));
    });
    pack.on("end", () => resolve(Buffer.concat(chunks)));
    pack.on("error", reject);
  });
  pack.entry({ name: posix.basename(fileName), type: "file", size: content.length, mode }, content);
  pack.finalize();
  return done;
}

/**
 * Extracts the first regular file from a tar stream returned by Docker getArchive.
 */
export async function extractSingleFileFromTar(stream: Readable): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const extract = tar.extract();
    let found: Buffer | undefined;

    extract.on("entry", (header, entryStream, next) => {
      if (header.type === "file" && !found) {
        const bufs: Buffer[] = [];
        entryStream.on("data", (chunk: unknown) => {
          bufs.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array));
        });
        entryStream.on("end", () => {
          found = Buffer.concat(bufs);
          next();
        });
        entryStream.on("error", reject);
      } else {
        entryStream.resume();
        next();
      }
    });

    extract.on("finish", () => {
      if (!found) {
        reject(new Error("Archive contained no regular file"));
        return;
      }
      resolve(found);
    });
    extract.on("error", reject);
    stream.on("error", reject);
    stream.pipe(extract);
  });
}
