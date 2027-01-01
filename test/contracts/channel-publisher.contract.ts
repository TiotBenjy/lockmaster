import { beforeEach, describe, expect, it } from 'vitest';
import type { PublishablePackage } from '#db/repos/publication.types.js';
import type {
  ChannelPublisher,
  ContentRequest,
  GenerationRef,
  PublishedKey,
  PublishSigner,
} from '#publish/publisher.types.js';
import { assertPublishedPath, resolvePublishedLink } from '#storage/paths.js';

// Suite de conformité de `ChannelPublisher` (ADR-0003, docs/01 §6) : APT, puis RPM et APK, et les faux.

export interface ChannelPublisherFixture {
  publisher: ChannelPublisher;
  /** Dépôt dont `key` est la clé active chez `signer`. */
  repo: GenerationRef['repo'];
  key: PublishedKey;
  signer: PublishSigner;
  /** Au moins un paquet publiable. */
  packages: readonly PublishablePackage[];
}

const DAY_MS = 86_400_000;

/** Même taille, un seul bit changé : seule une empreinte le détecte. */
function flipMiddleByte(data: Uint8Array): Uint8Array {
  if (data.length === 0) return new Uint8Array([1]);
  const altered = Uint8Array.from(data);
  const middle = Math.floor(altered.length / 2);
  altered[middle] = (altered[middle] ?? 0) ^ 0x01;
  return altered;
}

export function describeChannelPublisherContract(make: () => Promise<ChannelPublisherFixture>): void {
  describe('contrat ChannelPublisher', () => {
    let fixture: ChannelPublisherFixture;

    beforeEach(async () => {
      fixture = await make();
    });

    const ref = (number = 1, channel = 'stable'): GenerationRef => ({ repo: fixture.repo, channel, number });

    function contentRequest(): ContentRequest {
      const date = new Date();
      return {
        generation: ref(),
        packages: fixture.packages,
        previousPackages: () => [],
        date,
        validUntil: new Date(date.getTime() + 7 * DAY_MS),
      };
    }

    async function signedFiles(): Promise<Map<string, Uint8Array>> {
      const { publisher, key, signer } = fixture;
      const content = await publisher.buildContent(contentRequest());
      const signed = await publisher.sign({ generation: ref(), keyId: key.id, files: content.files, signer });
      return new Map([...content.files, ...signed]);
    }

    const directoryOf = (number = 1, channel = 'stable') =>
      fixture.publisher.generationDirectory(fixture.repo.name, channel, number);

    it('donne un dossier par canal et par génération, sous _gen, qui ne peut être un nom de canal', () => {
      const directories = [directoryOf(1), directoryOf(2), directoryOf(1, 'testing')];
      expect(new Set(directories).size).toBe(3);
      for (const directory of directories) {
        expect(assertPublishedPath(directory).split('/')).toContain('_gen');
      }
    });

    it('publie tout sous sa racine, que la vérification des cibles surveille', () => {
      const { publisher, repo } = fixture;
      const root = `${assertPublishedPath(publisher.publicRoot)}/`;
      const paths = [directoryOf(), publisher.packagePrefix(repo.name)];
      paths.push(...publisher.links(ref()).map((link) => link.path));
      for (const path of paths) expect(path.startsWith(root)).toBe(true);
    });

    it('bascule les mêmes liens à chaque génération, vers des fichiers ou dossiers de celle-ci', async () => {
      const files = await signedFiles();
      const links = fixture.publisher.links(ref(1));
      const paths = links.map((link) => link.path);
      expect(paths.length).toBeGreaterThan(0);
      expect(new Set(paths).size).toBe(paths.length);
      // Un lien absent de la génération suivante resterait sur une génération ramassée.
      expect(fixture.publisher.links(ref(2)).map((link) => link.path)).toEqual(paths);

      const published = [...files.keys()].map((file) => `${directoryOf()}/${file}`);
      for (const link of links) {
        expect(link.path.split('/')).not.toContain('_gen');
        const resolved = resolvePublishedLink(link.path, link.target);
        const isPublished = published.some((file) => file === resolved || file.startsWith(`${resolved}/`));
        expect(isPublished).toBe(true);
      }
    });

    it('range chaque paquet sous le préfixe du dépôt, distinct de celui des autres et des générations', async () => {
      const prefix = fixture.publisher.packagePrefix(fixture.repo.name);
      const content = await fixture.publisher.buildContent(contentRequest());
      expect(prefix.endsWith('/')).toBe(true);
      expect(content.entries.length).toBeGreaterThan(0);
      for (const entry of content.entries) expect(assertPublishedPath(entry.path).startsWith(prefix)).toBe(true);
      expect(fixture.publisher.packagePrefix(`${fixture.repo.name}2`).startsWith(prefix)).toBe(false);
    });

    it('ne valide que les chemins de fichiers de paquets de ce dépôt (retrait, invariant 4)', async () => {
      const { publisher, repo } = fixture;
      const content = await publisher.buildContent(contentRequest());
      expect(content.entries.length).toBeGreaterThan(0);
      for (const entry of content.entries) expect(publisher.assertPackagePath(repo.name, entry.path)).toBe(entry.path);
      const first = content.entries[0]?.path ?? '';
      const prefix = publisher.packagePrefix(repo.name);
      const refused = [
        first.replace(`/${repo.name}/`, `/${repo.name}-autre/`),
        `${directoryOf()}/${first.split('/').at(-1) ?? 'paquet'}`,
        `${prefix}../../autre/${first.split('/').at(-1) ?? 'paquet'}`,
        prefix.slice(0, -1),
      ];
      for (const path of refused) expect(() => publisher.assertPackagePath(repo.name, path)).toThrow();
    });

    it('produit une génération dont les signatures sont valides', async () => {
      const files = await signedFiles();
      await fixture.publisher.verifySignatures(files, fixture.key.publicKey, new Date(), ref());
    });

    it('refuse une génération sans signature, ou dont un fichier signé est altéré ou absent (G3)', async () => {
      const { publisher, key } = fixture;
      const unsigned = (await publisher.buildContent(contentRequest())).files;
      await expect(publisher.verifySignatures(unsigned, key.publicKey, new Date(), ref())).rejects.toThrow();

      const files = await signedFiles();
      for (const { file } of publisher.servedFiles(ref())) {
        const original = files.get(file) ?? new Uint8Array();
        const withAltered = new Map(files).set(file, flipMiddleByte(original));
        await expect(publisher.verifySignatures(withAltered, key.publicKey, new Date(), ref())).rejects.toThrow();

        const without = new Map(files);
        without.delete(file);
        await expect(publisher.verifySignatures(without, key.publicKey, new Date(), ref())).rejects.toThrow();
      }
    });

    it('refuse une génération dont un index est altéré, même un que les clients ne lisent pas en premier', async () => {
      const { publisher, key } = fixture;
      const indexes = [...(await publisher.buildContent(contentRequest())).files.keys()];
      const files = await signedFiles();
      for (const index of indexes) {
        const withAltered = new Map(files).set(index, flipMiddleByte(files.get(index) ?? new Uint8Array()));
        await expect(
          publisher.verifySignatures(withAltered, key.publicKey, new Date(), ref()),
          index,
        ).rejects.toThrow();
      }
    });

    it("annonce une péremption dans l'avenir, ou aucune", async () => {
      const expiresAt = fixture.publisher.expiresAt(await signedFiles());
      if (expiresAt !== null) expect(expiresAt.getTime()).toBeGreaterThan(Date.now());
    });

    it('fait comparer par HTTP des fichiers de la génération, lus à travers un lien', async () => {
      const files = await signedFiles();
      const { publisher } = fixture;
      const served = publisher.servedFiles(ref());
      expect(served.length).toBeGreaterThan(0);
      for (const { file, publicPath } of served) {
        expect(files.has(file)).toBe(true);
        const link = publisher
          .links(ref())
          .find(({ path }) => publicPath === path || publicPath.startsWith(`${path}/`));
        if (link === undefined) throw new Error(`hors des liens : ${publicPath}`);
        const throughLink = resolvePublishedLink(link.path, link.target) + publicPath.slice(link.path.length);
        expect(throughLink).toBe(`${directoryOf()}/${file}`);
      }
    });

    it('publie la clé sous keys/, dans des fichiers propres au dépôt (SEC-05)', async () => {
      const own = [...(await fixture.publisher.keyFiles(fixture.repo.name, fixture.key)).keys()];
      const other = [...(await fixture.publisher.keyFiles('autre', fixture.key)).keys()];
      expect(own.length).toBeGreaterThan(0);
      for (const path of own) {
        expect(assertPublishedPath(path).startsWith('keys/')).toBe(true);
        expect(other).not.toContain(path);
      }
    });
  });
}
