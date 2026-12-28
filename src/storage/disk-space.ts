import { statfs } from 'node:fs/promises';
import type { DiskSpace } from './types.js';

// Espace libre du système de fichiers de data_dir, pour les processus non privilégiés (bavail).

export function createDiskSpace(dataDir: string): DiskSpace {
  return {
    async freeBytes() {
      const stats = await statfs(dataDir);
      return stats.bavail * stats.bsize;
    },
  };
}
