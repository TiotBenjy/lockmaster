import { describe, expect, it } from 'vitest';
import { PERMISSIONS } from '#auth/permissions.js';
import { parseScope, rolesAllow, scopesAllow } from '#auth/scope.js';

// Résolution des droits (docs/02 §3.5) : rôles attribués par groupes, globaux ou limités à un dépôt ;
// portées des jetons d'API. Refus par défaut.

const INTERNE = 'repo-interne';
const AUTRE = 'repo-autre';

describe('rolesAllow', () => {
  it('refuse tout sans rôle', () => {
    for (const permission of PERMISSIONS) expect(rolesAllow([], permission, INTERNE)).toBe(false);
  });

  it('accorde à un rôle global ses permissions sur tous les dépôts et pour les ressources globales', () => {
    const reader = [{ role: 'reader' as const, repoId: null }];
    expect(rolesAllow(reader, 'repo:read', INTERNE)).toBe(true);
    expect(rolesAllow(reader, 'repo:read', AUTRE)).toBe(true);
    expect(rolesAllow(reader, 'pkg:upload', INTERNE)).toBe(false);
    const admin = [{ role: 'admin' as const, repoId: null }];
    for (const permission of PERMISSIONS) expect(rolesAllow(admin, permission, null)).toBe(true);
  });

  it('limite un rôle de dépôt à son dépôt et aux permissions à portée dépôt', () => {
    const uploader = [{ role: 'uploader' as const, repoId: INTERNE }];
    expect(rolesAllow(uploader, 'pkg:upload', INTERNE)).toBe(true);
    expect(rolesAllow(uploader, 'pkg:upload', AUTRE)).toBe(false);
    expect(rolesAllow(uploader, 'pkg:upload', null)).toBe(false);
    const maintainer = [{ role: 'maintainer' as const, repoId: INTERNE }];
    expect(rolesAllow(maintainer, 'pkg:promote', INTERNE)).toBe(true);
    expect(rolesAllow(maintainer, 'policy:manage', INTERNE)).toBe(false);
  });

  it('ignore un rôle auditor ou admin limité à un dépôt (uniquement globaux)', () => {
    expect(rolesAllow([{ role: 'admin', repoId: INTERNE }], 'repo:read', INTERNE)).toBe(false);
    expect(rolesAllow([{ role: 'auditor', repoId: INTERNE }], 'audit:read', null)).toBe(false);
    expect(rolesAllow([{ role: 'auditor', repoId: INTERNE }], 'repo:read', INTERNE)).toBe(false);
  });

  it("fait l'union des rôles", () => {
    const grants = [
      { role: 'reader' as const, repoId: null },
      { role: 'uploader' as const, repoId: INTERNE },
    ];
    expect(rolesAllow(grants, 'repo:read', AUTRE)).toBe(true);
    expect(rolesAllow(grants, 'pkg:upload', INTERNE)).toBe(true);
    expect(rolesAllow(grants, 'pkg:upload', AUTRE)).toBe(false);
  });
});

describe('parseScope', () => {
  it('lit une portée globale ou limitée à un dépôt', () => {
    expect(parseScope('pkg:upload')).toEqual({ permission: 'pkg:upload', repoName: null });
    expect(parseScope('pkg:upload:interne')).toEqual({ permission: 'pkg:upload', repoName: 'interne' });
  });

  it('refuse une permission inconnue, un nom de dépôt invalide, ou un dépôt sur une permission globale', () => {
    for (const scope of [
      'pkg:everything',
      'pkg:upload:Interne',
      'pkg:upload:a..b',
      'pkg:upload:',
      'system:read:interne',
      '',
      'pkg',
    ]) {
      expect(parseScope(scope)).toBeNull();
    }
  });
});

describe('scopesAllow', () => {
  it('accorde seulement ce que couvre une portée', () => {
    expect(scopesAllow(['pkg:upload:interne'], 'pkg:upload', 'interne')).toBe(true);
    expect(scopesAllow(['pkg:upload:interne'], 'pkg:upload', 'autre')).toBe(false);
    expect(scopesAllow(['pkg:upload:interne'], 'pkg:upload', null)).toBe(false);
    expect(scopesAllow(['pkg:upload'], 'pkg:upload', 'autre')).toBe(true);
    expect(scopesAllow(['pkg:upload'], 'repo:read', 'autre')).toBe(false);
    expect(scopesAllow(['pas une portée'], 'pkg:upload', 'interne')).toBe(false);
    expect(scopesAllow([], 'repo:read', null)).toBe(false);
  });
});
