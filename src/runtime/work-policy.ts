// Shared by explicitly selected work plans. Ordinary practice stays read-only.
export const workLimits = Object.freeze({
  files: 16, fileBytes: 65536, historyBytes: 4 << 20, snapshots: 64, pathBytes: 160,
  readBytes: 2000, cpuSeconds: 2, wallSeconds: 5, memoryMiB: 64, processes: 1,
  network: false, backend: process.platform, writable: 'declared-files-only',
});
export const commandNames=Object.freeze(['python3','wc','head','tail','od','sort','uniq','cut'] as const);
export const fileTools = ['list_files', 'read_file', 'write_file', 'edit_file', 'delete_file'] as const;
export type FileTool = typeof fileTools[number];
