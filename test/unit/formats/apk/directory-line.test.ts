import { describe, expect, it } from 'vitest';
import { writesDirectoryLine } from '#formats/apk/directoryless-replaces.js';

// Règle partagée avec la limite de paquets sans dossier par canal (docs/03 §4.3, docs/09 §M5). Chaque cas a été
// mesuré avec apk 2.14.4 et 2.14.12.

describe('entrée pour laquelle apk écrit une ligne F:', () => {
  it.each(['usr/', 'usr', 'usr//x/', 'usr/.'])('dossier %s : oui', (path) => {
    expect(writesDirectoryLine({ type: 'directory', path })).toBe(true);
  });

  it.each(['./', './usr/', '.cache/', 'usr/./x/'])('dossier %s : non', (path) => {
    expect(writesDirectoryLine({ type: 'directory', path })).toBe(false);
  });

  it('fichier : non, son dossier sans entrée n est pas créé', () => {
    expect(writesDirectoryLine({ type: 'file', path: 'usr/share/x' })).toBe(false);
  });
});
