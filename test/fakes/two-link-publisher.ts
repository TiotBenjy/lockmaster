import { createHash } from 'node:crypto';
import { LockmasterError } from '#domain/errors.js';
import { generationName, linkTo } from '#publish/layout.js';
import type {
  ChannelPublisher,
  ContentRequest,
  GenerationContent,
  GenerationLink,
  GenerationRef,
  PublishedKey,
  ServedFile,
  SignatureRequest,
} from '#publish/publisher.types.js';

// Publieur de test à deux liens par génération, un par architecture, chacun vers un fichier : la
// disposition d'un dépôt APK. Il se fait passer pour le format deb, seul créé par les tests de
// publication. Son index liste les chemins des paquets, un par ligne, puis une empreinte qui tient lieu de
// signature : aucun signataire n'est appelé.

const ARCHS = ['amd64', 'arm64'] as const;
const encoder = new TextEncoder();
const sha256 = (text: string) => createHash('sha256').update(text).digest('hex');

export class TwoLinkPublisher implements ChannelPublisher {
  readonly format = 'deb';
  readonly publicRoot: string = 'apt';

  generationDirectory(repoName: string, channel: string, number: number): string {
    return `apt/${repoName}/_gen/${channel}/${generationName(number)}`;
  }

  links({ repo, channel, number }: GenerationRef): GenerationLink[] {
    const directory = this.generationDirectory(repo.name, channel, number);
    return ARCHS.map((arch) => linkTo(`apt/${repo.name}/${channel}/${arch}/INDEX`, `${directory}/${arch}/INDEX`));
  }

  packagePrefix(repoName: string): string {
    return `apt/${repoName}/fichiers/`;
  }

  /** Un fichier de paquet est `<préfixe du dépôt><sha256>.pkg`, rien d'autre. */
  assertPackagePath(repoName: string, path: string): string {
    const prefix = this.packagePrefix(repoName);
    const isPackageFile = path.startsWith(prefix) && /^[0-9a-f]{64}\.pkg$/.test(path.slice(prefix.length));
    if (!isPackageFile) throw new LockmasterError('PUBLISHED_PATH_INVALID', 'chemin de paquet invalide');
    return path;
  }

  async buildContent({ generation, packages }: ContentRequest): Promise<GenerationContent> {
    const entries = packages.map((pkg) => ({
      path: `${this.packagePrefix(generation.repo.name)}${pkg.sha256}.pkg`,
      artifact: pkg.sha256,
      size: pkg.size,
    }));
    const index = encoder.encode(entries.map((entry) => `${entry.path}\n`).join(''));
    const files = new Map(ARCHS.map((arch) => [`${arch}/INDEX`, index]));
    return { files, entries, manifestSha256: sha256(entries.map((entry) => entry.artifact).join('\n')) };
  }

  async sign({ files }: SignatureRequest): Promise<Map<string, Uint8Array>> {
    const signed = new Map<string, Uint8Array>();
    for (const [path, data] of files) {
      const index = new TextDecoder().decode(data);
      signed.set(path, encoder.encode(`${index}#${sha256(index)}`));
    }
    return signed;
  }

  async verifySignatures(files: ReadonlyMap<string, Uint8Array>): Promise<void> {
    for (const arch of ARCHS) {
      const text = new TextDecoder().decode(files.get(`${arch}/INDEX`));
      const [index = '', signature] = text.split('#');
      if (signature !== sha256(index)) throw new LockmasterError('PUBLISH_SIGNATURE_INVALID', `INDEX ${arch} invalide`);
    }
  }

  expiresAt(): null {
    return null;
  }

  async keyFiles(repoName: string, key: PublishedKey): Promise<Map<string, Uint8Array>> {
    return new Map([[`keys/${repoName}.pub`, encoder.encode(key.publicKey)]]);
  }

  servedFiles({ repo, channel }: GenerationRef): ServedFile[] {
    return ARCHS.map((arch) => ({
      file: `${arch}/INDEX`,
      publicPath: `apt/${repo.name}/${channel}/${arch}/INDEX`,
    }));
  }
}
