import { verifyApk } from '#crypto/apk-rsa.js';
import { LockmasterError } from '#domain/errors.js';
import { apkKeyFile } from '#domain/repository-keys.js';
import type { SignedApkIndex } from '#formats/apk/index-builder.types.js';
import { readSignedApkIndex, signedApkIndex } from '#formats/apk/index-signature.js';
import { readApkIndexFiles } from '#formats/apk/signing-input.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { apkIndexPath, assertApkPackagePath } from '#storage/paths.js';
import { generationName, linkTo } from '../layout.js';
import type {
  ChannelPublisher,
  ContentRequest,
  GenerationContent,
  GenerationLink,
  GenerationRef,
  PublishedKey,
  PublishedRepository,
  ServedFile,
  SignatureRequest,
} from '../publisher.types.js';
import { belongsToIndex, buildApkGeneration, indexFile } from './generation.js';
import type { ApkPublisherOptions } from './types.js';

// Publieur APK (docs/03 §4.2 et §4.3, ADR-0017) : un APKINDEX.tar.gz signé RSA256 par architecture, et un lien
// vers chacun ; les paquets sont publiés avec les octets analysés, sans re-signature.

const encoder = new TextEncoder();
const options = { limits: DEFAULT_LIMITS };
const ARCH_LINE = /^A:(.*)$/gm;

const stagingInvalid = (reason: string) => new LockmasterError('PUBLISH_STAGING_INVALID', reason);

const keyUnavailable = (reason: string) => new LockmasterError('PUBLISH_KEY_UNAVAILABLE', reason);

/** apk cherche la clé sous le nom inscrit dans l'index : c'est celui que donnent les instructions client. */
function repositoryKeyFile({ name, signingKey }: PublishedRepository): string {
  if (signingKey === undefined || signingKey === null) throw keyUnavailable(`dépôt ${name} sans clé`);
  return apkKeyFile({ ...signingKey, repoName: name });
}

export class ApkPublisher implements ChannelPublisher {
  readonly format = 'apk';
  readonly publicRoot = 'apk';
  readonly #options: ApkPublisherOptions;

  constructor(publisherOptions: ApkPublisherOptions) {
    this.#options = publisherOptions;
  }

  generationDirectory(repoName: string, channel: string, number: number): string {
    return `apk/${repoName}/_gen/${channel}/${generationName(number)}`;
  }

  links({ repo, channel, number }: GenerationRef): GenerationLink[] {
    const directory = this.generationDirectory(repo.name, channel, number);
    return repo.archs.map((arch) =>
      linkTo(apkIndexPath({ repo: repo.name, channel, arch }), `${directory}/${indexFile(arch)}`),
    );
  }

  packagePrefix(repoName: string): string {
    return `apk/${repoName}/`;
  }

  assertPackagePath(repoName: string, path: string): string {
    return assertApkPackagePath(repoName, path);
  }

  async buildContent(request: ContentRequest): Promise<GenerationContent> {
    return buildApkGeneration(request, this.#options);
  }

  /** Remplace chaque index par le fichier complet : flux de signature, puis l'index lui-même. */
  async sign({ generation, keyId, files, signer }: SignatureRequest): Promise<Map<string, Uint8Array>> {
    const { repo, channel, number } = generation;
    if (repo.signingKey?.id !== keyId) throw keyUnavailable(`clé ${keyId} absente du dépôt ${repo.name}`);
    const keyFile = repositoryKeyFile(repo);
    if (signer.signApkIndex === undefined) throw keyUnavailable('signataire sans signature APKINDEX');
    const signed = new Map<string, Uint8Array>();
    for (const arch of repo.archs) {
      const index = files.get(indexFile(arch));
      if (index === undefined) throw stagingInvalid(`index ${arch} absent`);
      const context = { repo: repo.name, channel, generation: number, arch };
      const signature = await signer.signApkIndex(keyId, index, context);
      signed.set(indexFile(arch), signedApkIndex({ keyFile, signature, index }));
    }
    return signed;
  }

  /**
   * Un index signé par architecture du dépôt, et aucun autre fichier. Rien dans un APKINDEX ne dit son canal ni
   * sa génération : un index du même dépôt venu d'ailleurs n'est pas détecté ici.
   */
  async verifySignatures(
    files: ReadonlyMap<string, Uint8Array>,
    publicKey: string,
    _now: Date,
    { repo }: GenerationRef,
  ): Promise<void> {
    if (files.size !== repo.archs.length) throw stagingInvalid('un index par architecture attendu, et rien de plus');
    const expectedKeyFile = repositoryKeyFile(repo);
    // Toutes les signatures d'abord : une signature invalide, signe d'attaque ou de corruption, n'est jamais
    // masquée par l'anomalie moins grave d'un autre index.
    const verified = new Map<string, SignedApkIndex>();
    for (const arch of repo.archs) {
      const file = files.get(indexFile(arch));
      if (file === undefined) throw stagingInvalid(`index ${arch} absent`);
      verified.set(arch, await readVerifiedIndex(file, publicKey, arch));
    }
    for (const [arch, { keyFile, index }] of verified) {
      // Flux non signé : sous un autre nom, apk ne trouverait pas la clé et refuserait l'index.
      if (keyFile !== expectedKeyFile) throw stagingInvalid(`index ${arch} signé sous un autre nom de clé`);
      await assertIndexOfArchitecture(index, arch);
    }
  }

  /** Un APKINDEX n'a pas de date de péremption. */
  expiresAt(): null {
    return null;
  }

  async keyFiles(repoName: string, key: PublishedKey): Promise<Map<string, Uint8Array>> {
    return new Map([[`keys/${apkKeyFile({ ...key, repoName })}`, encoder.encode(key.publicKey)]]);
  }

  servedFiles({ repo, channel }: GenerationRef): ServedFile[] {
    return repo.archs.map((arch) => ({
      file: indexFile(arch),
      publicPath: apkIndexPath({ repo: repo.name, channel, arch }),
    }));
  }
}

async function readVerifiedIndex(file: Uint8Array, publicKey: string, arch: string): Promise<SignedApkIndex> {
  const signed = await readSignedApkIndex(file, options);
  if (verifyApk(publicKey, signed.index, signed.signature)) return signed;
  throw new LockmasterError('PUBLISH_SIGNATURE_INVALID', `signature de l'index ${arch} invalide`);
}

/** La clé signe toutes les architectures du dépôt : seuls les `A:` disent de laquelle vient un index. */
async function assertIndexOfArchitecture(index: Uint8Array, arch: string): Promise<void> {
  const { index: text } = await readApkIndexFiles(index, options);
  for (const [, listed = ''] of text.matchAll(ARCH_LINE)) {
    if (!belongsToIndex(listed, arch)) throw stagingInvalid(`index ${arch} d'une autre architecture`);
  }
}
