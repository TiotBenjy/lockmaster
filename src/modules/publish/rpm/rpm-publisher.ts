import { verifyDetached } from '#crypto/openpgp.js';
import { rpmKeyFile } from '#domain/repository-keys.js';
import { assertRpmPackagePath, rpmRepodataPath } from '#storage/paths.js';
import { generationName, linkTo } from '../layout.js';
import type {
  ChannelPublisher,
  ContentRequest,
  GenerationContent,
  GenerationLink,
  GenerationRef,
  IdentityContentRequest,
  PublishedFormat,
  PublishedKey,
  ServedFile,
  SignatureRequest,
} from '../publisher.types.js';
import { buildRpmGeneration, repodataDirectory } from './generation.js';
import {
  assertRepodataCovered,
  REPOMD_FILE,
  REPOMD_SIGNATURE_FILE,
  repodataByArchitecture,
  stagingInvalid,
} from './repodata-coverage.js';
import type { RpmPublisherOptions } from './types.js';

// Publieur RPM (docs/03 §3.2 à §3.4) : un dossier repodata/ par architecture, dont repomd.xml est signé à part
// (repomd.xml.asc), et un lien vers chacun. Les paquets sont publiés tels que stockés : en mode `resign`, c'est
// l'artefact re-signé avec la clé du dépôt.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Tout le publieur sauf la construction des index, seule à lire la base et les fichiers des paquets. */
export class RpmFormat implements PublishedFormat {
  readonly format = 'rpm';
  readonly publicRoot = 'rpm';

  generationDirectory(repoName: string, channel: string, number: number): string {
    return `rpm/${repoName}/_gen/${channel}/${generationName(number)}`;
  }

  links({ repo, channel, number }: GenerationRef): GenerationLink[] {
    const directory = this.generationDirectory(repo.name, channel, number);
    return repo.archs.map((arch) =>
      linkTo(rpmRepodataPath({ repo: repo.name, channel, arch }), `${directory}/${repodataDirectory(arch)}`),
    );
  }

  packagePrefix(repoName: string): string {
    return `rpm/${repoName}/`;
  }

  assertPackagePath(repoName: string, path: string): string {
    return assertRpmPackagePath(repoName, path);
  }

  async sign({ generation, keyId, files, signer }: SignatureRequest): Promise<Map<string, Uint8Array>> {
    const { repo, channel, number } = generation;
    const signed = new Map<string, Uint8Array>();
    for (const arch of repo.archs) {
      const directory = repodataDirectory(arch);
      const repomd = files.get(`${directory}/${REPOMD_FILE}`);
      if (repomd === undefined) throw stagingInvalid(`index ${arch} absent`);
      const context = { repo: repo.name, channel, generation: number, arch };
      const signature = await signer.signRpmRepomd(keyId, decoder.decode(repomd), context);
      signed.set(`${directory}/${REPOMD_SIGNATURE_FILE}`, encoder.encode(signature));
    }
    return signed;
  }

  /**
   * Un repodata/ signé par architecture du dépôt, et aucun autre fichier. Rien dans repomd.xml ne dit son dépôt,
   * son canal ni sa génération : un index du même dépôt venu d'un autre canal n'est pas détecté ici.
   */
  async verifySignatures(
    files: ReadonlyMap<string, Uint8Array>,
    publicKey: string,
    now: Date,
    { repo }: GenerationRef,
  ): Promise<void> {
    // Toutes les signatures d'abord : une signature invalide, signe d'attaque ou de corruption, n'est jamais
    // masquée par l'anomalie moins grave d'un autre fichier.
    const unsigned: string[] = [];
    for (const arch of repo.archs) {
      const repomd = files.get(`${repodataDirectory(arch)}/${REPOMD_FILE}`);
      const signature = files.get(`${repodataDirectory(arch)}/${REPOMD_SIGNATURE_FILE}`);
      if (repomd === undefined || signature === undefined) unsigned.push(arch);
      else await verifyDetached(publicKey, repomd, decoder.decode(signature), now);
    }
    if (unsigned.length > 0) throw stagingInvalid(`repomd.xml ou sa signature absents : ${unsigned.join(', ')}`);
    for (const [arch, directory] of repodataByArchitecture(files, repo.archs)) {
      await assertRepodataCovered(arch, directory);
    }
  }

  /** repomd.xml n'a pas de date de péremption. */
  expiresAt(): null {
    return null;
  }

  async keyFiles(repoName: string, key: PublishedKey): Promise<Map<string, Uint8Array>> {
    return new Map([[`keys/${rpmKeyFile(repoName)}`, encoder.encode(key.publicKey)]]);
  }

  servedFiles({ repo, channel }: GenerationRef): ServedFile[] {
    return repo.archs.flatMap((arch) =>
      [REPOMD_FILE, REPOMD_SIGNATURE_FILE].map((name) => ({
        file: `${repodataDirectory(arch)}/${name}`,
        publicPath: `${rpmRepodataPath({ repo: repo.name, channel, arch })}/${name}`,
      })),
    );
  }
}

export class RpmPublisher extends RpmFormat implements ChannelPublisher {
  readonly #options: RpmPublisherOptions;

  constructor(options: RpmPublisherOptions) {
    super();
    this.#options = options;
  }

  buildContent(request: ContentRequest): Promise<GenerationContent> {
    return this.buildFromIdentities(request);
  }

  buildFromIdentities(request: IdentityContentRequest): Promise<GenerationContent> {
    return buildRpmGeneration(request, this.#options);
  }
}
