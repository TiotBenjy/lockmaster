import { describe, expect, it } from 'vitest';
import { isReservedSetting } from '../../../src/domain/settings.js';

// Réglages réservés (SEC-21) : les clés `audit.*` pilotent l'audit (audit.purge_in_progress lève le
// trigger audit_no_delete) et ne s'écrivent jamais par le chemin ordinaire des réglages.

describe('isReservedSetting', () => {
  it.each([
    'audit.purge_in_progress',
    'audit.',
    'audit.checkpoint_interval',
    'AUDIT.purge_in_progress',
    'Audit.Purge_In_Progress',
  ])('réserve %s', (key) => {
    expect(isReservedSetting(key)).toBe(true);
  });

  it.each([
    'review.allow_self_approval',
    'retention.generations',
    'audit',
    'auditor.name',
    'xaudit.purge_in_progress',
    ' audit.purge_in_progress',
    '',
  ])('laisse passer %j', (key) => {
    expect(isReservedSetting(key)).toBe(false);
  });
});
