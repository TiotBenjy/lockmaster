import { publicKeyBinary, verifyClearsigned, verifyDetached } from '#crypto/openpgp.js';
import { LockmasterError } from '#domain/errors.js';
import { aptKeyringFiles } from '#domain/repository-keys.js';
import { parseRelease } from '#formats/deb/release.js';
import { assertPoolPackagePath } from '#storage/paths.js';
import { generationName, linkTo } from '../layout.js';
import type {
  ChannelPublisher,
  ContentRequest,
  GenerationContent,
  GenerationLink,
  GenerationRef,
  PublishedKey,
  ServedFile,
  SignatureRequest,
} from '../publisher.types.js';
import { buildAptGeneration, releaseLabel } from './generation.js';
import { assertReleaseCovers } from './release-coverage.js';

// Publieur APT (docs/03 §2.2 à §2.4) : un lien `dists/<suite>` par canal, un `pool/` commun aux canaux du
// dépôt, un Release signé en clair (InRelease) et à part (Release.gpg).

const encoder = new TextEncoder();

/** Trousseau d'un dépôt sous keys/ : un fichier par dépôt (SEC-05 : une clé ne vaut que pour son dépôt). */
export function keyringPaths(repoName: string) {
  const { binary, armored } = aptKeyringFiles(repoName);
  return { binary: `keys/${binary}`, armored: `keys/${armored}` };
}

function textOf(files: ReadonlyMap<string, Uint8Array>, name: string): string {
  const data = files.get(name);
  if (data === undefined) throw new LockmasterError('PUBLISH_STAGING_INVALID', `${name} absent du staging`);
  return new TextDecoder().decode(data);
}

/** La clé signe tous les canaux du dépôt : seuls Suite et Label disent duquel vient ce Release. */
function assertReleaseOfChannel(text: string, { repo, channel }: GenerationRef): void {
  const release = parseRelease(text);
  const isExpected = release.suite === channel && release.label === releaseLabel(repo.originLabel, channel);
  if (!isExpected) throw new LockmasterError('PUBLISH_STAGING_INVALID', `Release d'un autre canal que ${channel}`);
}

export class AptPublisher implements ChannelPublisher {
  readonly format = 'deb';
  readonly publicRoot = 'apt';

  generationDirectory(repoName: string, channel: string, number: number): string {
    return `apt/${repoName}/_gen/${channel}/${generationName(number)}`;
  }

  /** Chemin lu par apt, commun à toutes les générations du canal. */
  #suiteLink(repoName: string, channel: string): string {
    return `apt/${repoName}/dists/${channel}`;
  }

  links({ repo, channel, number }: GenerationRef): GenerationLink[] {
    return [linkTo(this.#suiteLink(repo.name, channel), this.generationDirectory(repo.name, channel, number))];
  }

  packagePrefix(repoName: string): string {
    return `apt/${repoName}/pool/`;
  }

  assertPackagePath(repoName: string, path: string): string {
    return assertPoolPackagePath(repoName, path);
  }

  async buildContent(request: ContentRequest): Promise<GenerationContent> {
    const { files, entries, manifestSha256 } = buildAptGeneration({
      repo: request.generation.repo,
      suite: request.generation.channel,
      packages: request.packages,
      previous: request.previousPackages(),
      date: request.date,
      validUntil: request.validUntil,
    });
    return { files, entries, manifestSha256 };
  }

  async sign({ generation, keyId, files, signer }: SignatureRequest): Promise<Map<string, Uint8Array>> {
    const context = { repo: generation.repo.name, channel: generation.channel, generation: generation.number };
    const signature = await signer.signAptRelease(keyId, textOf(files, 'Release'), context);
    return new Map([
      ['InRelease', encoder.encode(signature.inRelease)],
      ['Release.gpg', encoder.encode(signature.releaseGpg)],
    ]);
  }

  /** Le texte signé doit être exactement le Release de la génération, et Release décrire tous ses index. */
  async verifySignatures(
    files: ReadonlyMap<string, Uint8Array>,
    publicKey: string,
    now: Date,
    generation: GenerationRef,
  ): Promise<void> {
    const release = textOf(files, 'Release');
    const inRelease = textOf(files, 'InRelease');
    const releaseGpg = textOf(files, 'Release.gpg');
    const signedText = await verifyClearsigned(publicKey, inRelease, now);
    if (signedText !== release) {
      throw new LockmasterError('PUBLISH_SIGNATURE_INVALID', 'InRelease ne signe pas le Release construit');
    }
    await verifyDetached(publicKey, encoder.encode(release), releaseGpg, now);
    assertReleaseOfChannel(release, generation);
    assertReleaseCovers(release, files);
  }

  expiresAt(files: ReadonlyMap<string, Uint8Array>): Date {
    return parseRelease(textOf(files, 'Release')).validUntil;
  }

  async keyFiles(repoName: string, key: PublishedKey): Promise<Map<string, Uint8Array>> {
    const paths = keyringPaths(repoName);
    return new Map([
      [paths.binary, await publicKeyBinary(key.publicKey)],
      [paths.armored, encoder.encode(key.publicKey)],
    ]);
  }

  servedFiles({ repo, channel }: GenerationRef): ServedFile[] {
    return [{ file: 'InRelease', publicPath: `${this.#suiteLink(repo.name, channel)}/InRelease` }];
  }
}
