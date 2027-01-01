import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import type { PackageFile, PublishTarget } from '#publish/targets/types.js';

// Suite de conformité de `PublishTarget` (ADR-0003) : cible locale, rsync (M9) et faux en mémoire.

const enc = (text: string) => new TextEncoder().encode(text);
const dec = (bytes: Uint8Array | null) => (bytes === null ? null : new TextDecoder().decode(bytes));
const sha256 = (data: Uint8Array) => createHash('sha256').update(data).digest('hex');

function packageFile(path: string, content: string, patch: Partial<PackageFile> = {}): PackageFile {
  const data = enc(content);
  return {
    path,
    sha256: sha256(data),
    size: data.length,
    open: async function* () {
      yield data.subarray(0, 3);
      yield data.subarray(3);
    },
    ...patch,
  };
}

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${(error as Error).message}`;
  }
}

const POOL = 'apt/debian/pool/main/a/acme/acme_1.0_amd64.deb';

export function describePublishTargetContract(make: () => Promise<PublishTarget> | PublishTarget): void {
  describe('contrat PublishTarget', () => {
    it('écrit un fichier de paquet, le relit, et rend « present » pour le même contenu', async () => {
      const target = await make();
      await target.prepare();
      expect(await target.putPackage(packageFile(POOL, 'paquet v1'))).toBe('written');
      expect(dec(await target.readPublic(POOL))).toBe('paquet v1');
      expect(await target.putPackage(packageFile(POOL, 'paquet v1'))).toBe('present');
    });

    it('ne crée aucune zone absente si elles doivent exister (TARGET_ZONE_MISSING)', async () => {
      const target = await make();
      const prepareExisting = () => target.prepare({ zonesMustExist: true });
      expect(await codeOf(prepareExisting)).toBe('TARGET_ZONE_MISSING');
      // Un second refus : le premier n'a rien créé.
      expect(await codeOf(prepareExisting)).toBe('TARGET_ZONE_MISSING');
      await target.prepare();
      expect(await codeOf(prepareExisting)).toBe('aucune erreur');
    });

    it("n'écrase jamais un fichier de paquet existant au contenu différent (TARGET_FILE_CONFLICT)", async () => {
      const target = await make();
      await target.prepare();
      await target.putPackage(packageFile(POOL, 'paquet v1'));
      expect(await codeOf(() => target.putPackage(packageFile(POOL, 'paquet falsifié')))).toBe('TARGET_FILE_CONFLICT');
      expect(dec(await target.readPublic(POOL))).toBe('paquet v1');
    });

    it("refuse un flux dont le sha256 ou la taille diffèrent de l'annonce, sans rien laisser (SEC-25)", async () => {
      const target = await make();
      await target.prepare();
      const announced = packageFile(POOL, 'contenu analysé');
      const swapped = packageFile(POOL, 'contenu échangé');
      const mismatch = { ...announced, open: swapped.open, size: swapped.size };
      expect(await codeOf(() => target.putPackage(mismatch))).toBe('TARGET_CONTENT_MISMATCH');
      expect(await target.readPublic(POOL)).toBeNull();
      const wrongSize = { ...announced, size: announced.size + 1 };
      expect(await codeOf(() => target.putPackage(wrongSize))).toBe('TARGET_CONTENT_MISMATCH');
      expect(await target.readPublic(POOL)).toBeNull();
    });

    it('refuse tout chemin hors de public/ ou non conforme (PUBLISHED_PATH_INVALID)', async () => {
      const target = await make();
      await target.prepare();
      for (const path of ['../x.deb', '/etc/passwd', 'apt/../../x', 'apt/.hidden', 'apt//x', '']) {
        expect(await codeOf(() => target.putPackage(packageFile(path, 'x')))).toBe('PUBLISHED_PATH_INVALID');
      }
      expect(await codeOf(() => target.putGeneration('apt/r/_gen/s/../../x', new Map()))).toBe(
        'PUBLISHED_PATH_INVALID',
      );
      expect(await codeOf(() => target.readPublic('../.lockmaster-target.json'))).toBe('PUBLISHED_PATH_INVALID');
    });

    it('envoie une génération, bascule le lien de façon atomique et lit à travers lui', async () => {
      const target = await make();
      await target.prepare();
      await target.putGeneration('apt/debian/_gen/stable/000001', new Map([['InRelease', enc('g1')]]));
      await target.putGeneration(
        'apt/debian/_gen/stable/000002',
        new Map([
          ['InRelease', enc('g2')],
          ['main/binary-amd64/Packages', enc('p2')],
        ]),
      );
      expect(await target.readLink('apt/debian/dists/stable')).toBeNull();
      await target.switchLink('apt/debian/dists/stable', '../_gen/stable/000001');
      expect(dec(await target.readPublic('apt/debian/dists/stable/InRelease'))).toBe('g1');
      await target.switchLink('apt/debian/dists/stable', '../_gen/stable/000002');
      expect(await target.readLink('apt/debian/dists/stable')).toBe('../_gen/stable/000002');
      expect(dec(await target.readPublic('apt/debian/dists/stable/main/binary-amd64/Packages'))).toBe('p2');
    });

    it('refuse de réécrire une génération existante et un lien qui sortirait de public/', async () => {
      const target = await make();
      await target.prepare();
      await target.putGeneration('apt/debian/_gen/stable/000001', new Map([['InRelease', enc('g1')]]));
      expect(
        await codeOf(() => target.putGeneration('apt/debian/_gen/stable/000001', new Map([['InRelease', enc('x')]]))),
      ).toBe('TARGET_GENERATION_EXISTS');
      expect(dec(await target.readPublic('apt/debian/_gen/stable/000001/InRelease'))).toBe('g1');
      for (const bad of ['../../../../etc', '/etc', '../_gen/stable/../../../../..', '../_gen/x/../stable/000001']) {
        expect(await codeOf(() => target.switchLink('apt/debian/dists/stable', bad))).toBe('PUBLISHED_PATH_INVALID');
      }
    });

    it("refuse de basculer vers une génération absente, et le lien reste sur l'ancienne", async () => {
      const target = await make();
      await target.prepare();
      await target.putGeneration('apt/debian/_gen/stable/000001', new Map([['InRelease', enc('g1')]]));
      await target.switchLink('apt/debian/dists/stable', '../_gen/stable/000001');
      expect(await codeOf(() => target.switchLink('apt/debian/dists/stable', '../_gen/stable/000002'))).toBe(
        'TARGET_LINK_TARGET_MISSING',
      );
      expect(await target.readLink('apt/debian/dists/stable')).toBe('../_gen/stable/000001');
    });

    it('écrit et remplace un fichier public hors pool (clés publiques)', async () => {
      const target = await make();
      await target.prepare();
      await target.writePublic('keys/lockmaster-debian.asc', enc('clé 1'));
      await target.writePublic('keys/lockmaster-debian.asc', enc('clé 2'));
      expect(dec(await target.readPublic('keys/lockmaster-debian.asc'))).toBe('clé 2');
      expect(await codeOf(() => target.writePublic('keys/../../x', enc('')))).toBe('PUBLISHED_PATH_INVALID');
      // Hors de keys/ : jamais par cette voie, qui remplace (immuabilité des paquets et des générations).
      expect(await codeOf(() => target.writePublic(POOL, enc('')))).toBe('TARGET_PATH_REFUSED');
      expect(await codeOf(() => target.writePublic('apt/debian/_gen/stable/000001/InRelease', enc('')))).toBe(
        'TARGET_PATH_REFUSED',
      );
    });

    it('remplace toute la zone privée et la relit', async () => {
      const target = await make();
      await target.prepare();
      await target.writePrivate(
        new Map([
          ['public-repos/debian', enc('')],
          ['htpasswd/old.htpasswd', enc('a:b\n')],
        ]),
      );
      await target.writePrivate(
        new Map([
          ['public-repos/debian', enc('')],
          ['public-repos/other', enc('')],
        ]),
      );
      const files = await target.readPrivate();
      expect([...files.keys()].sort()).toEqual(['public-repos/debian', 'public-repos/other']);
      expect(await codeOf(() => target.writePrivate(new Map([['../escape', enc('')]])))).toBe('PUBLISHED_PATH_INVALID');
    });

    it("garde l'état de la cible, hors de public/", async () => {
      const target = await make();
      await target.prepare();
      expect(await target.readState()).toBeNull();
      await target.writeState(enc('{"v":1}'));
      await target.writeState(enc('{"v":2}'));
      expect(dec(await target.readState())).toBe('{"v":2}');
    });

    it('inventorie sans suivre les liens et supprime fichiers et dossiers', async () => {
      const target = await make();
      await target.prepare();
      await target.putPackage(packageFile(POOL, 'paquet'));
      await target.putGeneration('apt/debian/_gen/stable/000001', new Map([['InRelease', enc('g1')]]));
      await target.switchLink('apt/debian/dists/stable', '../_gen/stable/000001');
      const entries = await target.inventory('apt/debian');
      const kinds = Object.fromEntries(entries.map((entry) => [entry.path, entry.kind]));
      expect(kinds[POOL]).toBe('file');
      expect(kinds['apt/debian/dists/stable']).toBe('link');
      expect(kinds['apt/debian/_gen/stable/000001']).toBe('directory');
      expect(entries.find((entry) => entry.kind === 'link')?.linkTarget).toBe('../_gen/stable/000001');
      expect(Object.keys(kinds)).not.toContain('apt/debian/dists/stable/InRelease');
      await target.remove([POOL, 'apt/debian/_gen/stable/000001', 'apt/debian/absent']);
      expect(await target.readPublic(POOL)).toBeNull();
      expect(await target.readPublic('apt/debian/_gen/stable/000001/InRelease')).toBeNull();
      expect(await target.inventory('apt/absent')).toEqual([]);
    });
  });
}

/** Cible sur laquelle un tiers a écrit, hors de l'application. */
export interface TamperedTarget {
  target: PublishTarget;
  /** Remplace `.lockmaster-target.json` par un lien. */
  linkState(): void;
  /** Pose un lien dans private/. */
  linkInPrivate(): void;
  /**
   * Remplace private/<name> par un lien vers un dossier d'un tiers, hors de la cible, qui contient le marqueur
   * `prive` et le htpasswd `prive.htpasswd`.
   */
  linkPrivateDirectory(name: 'public-repos' | 'htpasswd'): void;
  /** Fichiers du dossier du tiers et leur contenu. */
  outsideFiles(): Record<string, string>;
}

/**
 * Dérive lisible : un lien à la place du fichier d'état ou dans private/ lève TARGET_DRIFT (la vérification
 * le signale et poursuit, au lieu de déclarer la cible illisible), et l'écriture suivante le remplace.
 */
export function describePublishTargetDriftContract(make: () => TamperedTarget): void {
  describe('contrat PublishTarget : dérive', () => {
    it("signale un état devenu un lien (TARGET_DRIFT) et le remplace à l'écriture", async () => {
      const { target, linkState } = make();
      await target.prepare();
      await target.writeState(enc('{"v":1}'));
      linkState();
      expect(await codeOf(() => target.readState())).toBe('TARGET_DRIFT');
      await target.writeState(enc('{"v":2}'));
      expect(dec(await target.readState())).toBe('{"v":2}');
    });

    it("signale un lien posé dans private/ (TARGET_DRIFT) et le retire à l'écriture", async () => {
      const { target, linkInPrivate } = make();
      await target.prepare();
      const files = new Map([['public-repos/debian', enc('')]]);
      await target.writePrivate(files);
      linkInPrivate();
      expect(await codeOf(() => target.readPrivate())).toBe('TARGET_DRIFT');
      await target.writePrivate(files);
      expect([...(await target.readPrivate()).keys()]).toEqual(['public-repos/debian']);
    });

    // Un lien à la place de public-repos/ ouvre un dépôt privé si son dossier contient le marqueur : le lien
    // disparaît avant toute écriture, et rien n'est écrit ni supprimé à travers lui.
    it.each(['public-repos', 'htpasswd'] as const)(
      'remplace private/%s devenu un lien, sans le suivre',
      async (name) => {
        const { target, linkPrivateDirectory, outsideFiles } = make();
        await target.prepare();
        const files = new Map([
          ['public-repos/debian', enc('')],
          ['htpasswd/prive.htpasswd', enc('ci:$6$attendu\n')],
        ]);
        await target.writePrivate(files);
        linkPrivateDirectory(name);
        const before = outsideFiles();
        expect(Object.keys(before).sort()).toEqual(['prive', 'prive.htpasswd']);
        expect(await codeOf(() => target.readPrivate())).toBe('TARGET_DRIFT');
        await target.writePrivate(files);
        expect(await target.readPrivate()).toEqual(files);
        expect(outsideFiles()).toEqual(before);
      },
    );
  });
}
