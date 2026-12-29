import type { ScanRunTable } from '../schema.js';

// Types des exécutions d'analyse (docs/05 scan_run). Le code est dans scans.ts.

export type ScannerName = ScanRunTable['scanner'];
export type ScanStatus = ScanRunTable['status'];

export interface NewScanRun {
  id: string;
  packageId: string;
  scanner: ScannerName;
  scannerVersion: string | null;
  dbVersion: string | null;
  status: ScanStatus;
  /** Résumé JSON (inventaire, flux analysés, nombre de constats) ; jamais de contenu de paquet brut. */
  summary: Record<string, unknown>;
  startedAt: number;
  finishedAt: number | null;
}
