import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { apkFromControl, codeOf, ELF, patchedControl } from './control-header.helpers.js';

const runs = Number(process.env['FC_NUM_RUNS'] ?? 300);

/** Ramène une chaîne arbitraire à des octets latin1 (un code par octet). */
const latin1 = (text: string) => [...text].map((char) => String.fromCharCode(char.charCodeAt(0) & 0xff)).join('');

describe('premier en-tête du membre contrôle APK (propriétés)', () => {
  // Une magie d'exécutable ou une seconde magie tar posée n'importe où dans les octets que peut atteindre un
  // script forgé (1 à 507, ADR-0017), avec d'autres octets quelconques, n'est jamais acceptée.
  it("n'accepte aucune magie d'exécutable ni seconde magie ustar dans le premier bloc", async () => {
    const magic = fc.constantFrom('#!', ELF, 'MZ', 'ustar');
    const noise = fc.array(fc.tuple(fc.integer({ min: 0, max: 511 }), fc.string({ maxLength: 4 })), {
      maxLength: 3,
    });
    await fc.assert(
      fc.asyncProperty(magic, fc.integer({ min: 1, max: 507 }), noise, async (bytes, offset, others) => {
        // La somme de contrôle (148 à 155) est recalculée après coup et effacerait la magie.
        fc.pre(!(bytes === 'ustar' && offset === 257) && (offset < 148 || offset >= 156));
        const patches = [...others.map(([at, text]) => [at, latin1(text)] as const), [offset, bytes] as const];
        // Le bruit peut faire refuser le paquet plus tôt (taille modifiée : FORMAT_TRUNCATED) : seul compte le refus.
        expect(await codeOf(apkFromControl(patchedControl(patches)))).toMatch(/^FORMAT_/);
      }),
      { numRuns: runs },
    );
  });
});
