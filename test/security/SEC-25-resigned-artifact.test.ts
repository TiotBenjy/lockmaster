import { createHash } from 'node:crypto';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { GeneratedOpenPgpKey } from '#crypto/openpgp.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import type { ResignDeps } from '#pipeline/resign.types.js';
import { PUBLISH_JOB_KIND } from '#publish/job.js';
import type { MalwareScanner } from '#scan/types.js';
import type { MemoryBlobs } from '#test/fakes/blobs.js';
import { FakeMalwareScanner } from '#test/fakes/malware-scanner.js';
import { InProcessAnalyzer } from '#test/fakes/package-analyzer.js';
import { generateRpmKey, LocalRpmSigner, ResignFixture } from '#test/helpers/resign.js';

// SEC-25, artefact re-signé : ce qui est publié est exactement le paquet approuvé, signé par la clé de son dépôt,
// et ce fichier-là est passé à l'antivirus. Tout écart laisse le paquet hors du canal.

let key: GeneratedOpenPgpKey;
let otherKey: GeneratedOpenPgpKey;
let fx: ResignFixture;
beforeAll(async () => {
  [key, otherKey] = await Promise.all([generateRpmKey(), generateRpmKey()]);
});
beforeEach(() => {
  fx = new ResignFixture(key);
});
afterEach(() => fx.close());

const sha256 = (data: Uint8Array) => createHash('sha256').update(data).digest('hex');

async function contentOf(data: AsyncIterable<Uint8Array>): Promise<Buffer> {
  const parts: Uint8Array[] = [];
  for await (const chunk of data) parts.push(chunk);
  return Buffer.concat(parts);
}

/** Antivirus dont la base ne reconnaît un malware que dans l'artefact re-signé, pas dans l'original. */
class ArtifactOnlyScanner extends FakeMalwareScanner implements MalwareScanner {
  constructor(readonly original: string) {
    super();
  }

  override async scan(data: AsyncIterable<Uint8Array>) {
    const content = await contentOf(data);
    const isArtifact = content.subarray(0, 4).toString('hex') === 'edabeedb' && sha256(content) !== this.original;
    if (isArtifact) return { status: 'found' as const, signature: 'Test.Artefact' };
    return { status: 'clean' as const };
  }
}

/** Stockage qui altère chaque contenu écrit, à `offset` depuis la fin. */
function corruptingBlobs(blobs: MemoryBlobs, offset: number): MemoryBlobs {
  const corrupting = Object.create(blobs) as MemoryBlobs;
  for (const method of ['filePath', 'source', 'remove', 'has', 'read'] as const) {
    Object.defineProperty(corrupting, method, { value: blobs[method].bind(blobs) });
  }
  corrupting.write = async (source, options) => {
    const content = await contentOf(source);
    const at = content.length - offset;
    content[at] = (content[at] ?? 0) ^ 1;
    async function* altered() {
      yield content;
    }
    return blobs.write(altered(), options);
  };
  return corrupting;
}

/** Le paquet a fini en échec définitif : état `error`, aucun artefact retenu, rien à publier. */
function expectRefused(id: string, original: string): void {
  expect(fx.package(id)).toMatchObject({ state: 'error', artifact: original });
  expect(fx.published()).toEqual([]);
  expect(fx.jobs(PUBLISH_JOB_KIND)).toEqual([]);
  expect(fx.db.prepare('SELECT count(*) AS n FROM artifact WHERE derived_from IS NOT NULL').get()).toEqual({ n: 0 });
  expect(fx.blobs.count()).toBe(1);
}

describe('SEC-25 : rien n est publiable avant la fin de la re-signature', () => {
  it('le canal reste vide à chaque étape', async () => {
    const { id } = await fx.approve();
    const seen: [string, string[]][] = [];
    const observe = (step: string) => void seen.push([step, fx.published()]);
    const analyzer = new InProcessAnalyzer();
    const patch: Partial<ResignDeps> = {
      inspector: {
        inspectRpm: (target) => {
          observe('inspection');
          return analyzer.inspectRpm(target);
        },
      },
      analyzer: {
        inspect: (target, consume) => {
          observe('antivirus');
          return analyzer.inspect(target, consume);
        },
        parse: (target) => {
          observe('relecture');
          return analyzer.parse(target);
        },
      },
    };
    fx.signer.before = () => observe('signature');
    expect(await fx.runJob(id, patch)).toBeNull();
    expect(seen).toEqual([
      ['inspection', []],
      ['signature', []],
      ['antivirus', []],
      ['relecture', []],
    ]);
    expect(fx.published()).toHaveLength(1);
  });
});

describe('SEC-25 : antivirus de l artefact', () => {
  it('un malware vu seulement dans l artefact : rejet définitif, blob supprimé, jamais rejoué', async () => {
    const { id, original } = await fx.approve();
    const malware = new ArtifactOnlyScanner(original);
    expect(await fx.runJob(id, { malware })).toBeNull();
    expect(fx.package(id)).toMatchObject({ state: 'rejected', rejection: 'malware', artifact: original });
    expect(fx.published()).toEqual([]);
    expect(fx.blobs.count()).toBe(1);
    const scan = fx.db.prepare("SELECT status FROM scan_run WHERE scanner = 'clamav'").all();
    expect(scan).toEqual([{ status: 'fail' }]);

    expect(await fx.runJob(id)).toBeNull();
    expect(fx.package(id).state).toBe('rejected');
    expect(fx.published()).toEqual([]);
  });
});

describe('SEC-25 : l artefact ne diffère de l original approuvé que par sa signature', () => {
  it.each([
    ['payload', 1],
    ['début du fichier', 0],
  ])('artefact altéré à l écriture (%s) : refusé', async (place, offset) => {
    const { id, original } = await fx.approve();
    const size = place === 'payload' ? offset : (await contentOf(fx.blobs.read(original))).length;
    expect(await fx.runJob(id, { blobs: corruptingBlobs(fx.blobs, size) })).toBeNull();
    expectRefused(id, original);
  });

  it('blob de l original remplacé par un autre RPM valide : refusé, même signable', async () => {
    const { id, original } = await fx.approve();
    const attacker = new ResignFixture(key);
    const swapped = await attacker.approve({ release: '4.el9' });
    const path = attacker.blobs.filePath(swapped.original);
    const size = (await contentOf(attacker.blobs.read(swapped.original))).length;
    const inspector = {
      inspectRpm: () => new InProcessAnalyzer().inspectRpm({ format: 'rpm', path, size, limits: DEFAULT_LIMITS }),
    };
    expect(await fx.runJob(id, { inspector })).toBeNull();
    attacker.close();
    expect(fx.signer.signatures).toBe(0);
    expectRefused(id, original);
  });

  it('une relecture différente du paquet approuvé est refusée', async () => {
    const { id, original } = await fx.approve();
    const analyzer = new InProcessAnalyzer();
    const lying = {
      inspect: analyzer.inspect.bind(analyzer),
      parse: async (input: Parameters<InProcessAnalyzer['parse']>[0]) => ({
        ...(await analyzer.parse(input)),
        provides: [{ name: 'openssl' }],
      }),
    };
    expect(await fx.runJob(id, { analyzer: lying })).toBeNull();
    expectRefused(id, original);
  });
});

describe('SEC-25 : la signature est celle de la clé du dépôt', () => {
  it('signature valide d une autre clé : refusée', async () => {
    const { id, original } = await fx.approve();
    expect(await fx.runJob(id, { signer: new LocalRpmSigner(otherKey) })).toBeNull();
    expectRefused(id, original);
  });

  it('un artefact re-signé par un dépôt, déposé dans un autre, y est re-signé à son tour', async () => {
    const first = await fx.approve();
    await fx.runJob(first.id);
    const fromFirst = fx.package(first.id).artifact;
    const second = fx.addRepository('autre', otherKey);
    const copied = await fx.approveBytes(await contentOf(fx.blobs.read(fromFirst)), second);
    expect(copied.original).toBe(fromFirst);
    expect(fx.published(second)).toEqual([]);

    expect(await fx.runJob(copied.id, { signer: new LocalRpmSigner(otherKey) })).toBeNull();
    const fromSecond = fx.package(copied.id).artifact;
    expect(fromSecond).not.toBe(fromFirst);
    expect(fx.published(second)).toEqual([fromSecond]);
    expect(fx.resignature(copied.id)?.keyFingerprint).toBe(otherKey.fingerprint);
  });
});

describe('SEC-25 : la base refuse le contournement', () => {
  it('ni échange direct du contenu, ni entrée directe dans le canal', async () => {
    const { id } = await fx.approve();
    const other = await fx.approve({ name: 'acme-autre' });
    const swap = fx.db.prepare('UPDATE package_version SET artifact = ? WHERE id = ?');
    expect(() => swap.run(other.original, id)).toThrow(/re-signed artifact/);
    const enter = fx.db.prepare(
      "INSERT INTO channel_entry (channel_id, package_id, added_at) VALUES ('canal-interne', ?, 0)",
    );
    expect(() => enter.run(id)).toThrow(/re-signed/);
  });
});
