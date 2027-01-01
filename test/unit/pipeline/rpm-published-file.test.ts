import { posix } from 'node:path';
import { describe, expect, it } from 'vitest';
import { FORMAT_RULES } from '#pipeline/format-rules/registry.js';
import { rpmPackagePath } from '#storage/paths.js';

// La réception compare des noms de fichiers, la publication écrit des chemins : les deux doivent donner le même nom,
// sinon la réception laisserait passer deux versions que rpm ne distingue pas (docs/03 §3.2).

const repo = { components: ['main'] };
const identity = { name: 'acme-app', arch: 'x86_64', source: 'acme-app' };
const directory = { repo: 'rocky-9', channel: 'stable', arch: 'x86_64', packageArch: 'x86_64' };

describe('nom de fichier RPM à la réception', () => {
  it.each([
    ['1.0-1.el9', 'acme-app-1.0-1.el9.x86_64.rpm'],
    ['1:1.0-1.el9', 'acme-app-1.0-1.el9.x86_64.rpm'],
    ['2:1.0~rc1^git2-3', 'acme-app-1.0~rc1^git2-3.x86_64.rpm'],
  ])('est celui du fichier publié, sans epoch : %s', (version, expected) => {
    const published = rpmPackagePath({ ...directory, name: identity.name, version, sha256: 'a'.repeat(64) });
    expect(posix.basename(published)).toBe(expected);
    expect(FORMAT_RULES.rpm.publishedFile(repo, { ...identity, version })).toBe(expected);
  });
});
