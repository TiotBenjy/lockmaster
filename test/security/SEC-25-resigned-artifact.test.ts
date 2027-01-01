import { createHash } from 'node:crypto';
import { basename } from 'node:path';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { GeneratedOpenPgpKey } from '#crypto/openpgp.js';
import type { ParsedPackage } from '#domain/package.js';
import type { RpmIndex } from '#domain/package-index.types.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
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

/** Stockage du test, dont certaines méthodes sont remplacées. */
function blobsWith(patch: Partial<Pick<ResignDeps['blobs'], 'write' | 'source'>>): ResignDeps['blobs'] {
  const { blobs } = fx;
  return {
    filePath: (sha) => blobs.filePath(sha),
    has: (sha) => blobs.has(sha),
    read: (sha) => blobs.read(sha),
    remove: (sha) => blobs.remove(sha),
    source: (sha, size) => blobs.source(sha, size),
    write: (source, options) => blobs.write(source, options),
    ...patch,
  };
}

/** Workers d'analyse qui altèrent de la même façon tout ce qu'ils lisent : inspection et relecture concordent. */
function lyingWorkers(alter: (parsed: ParsedPackage) => ParsedPackage): Pick<ResignDeps, 'inspector' | 'analyzer'> {
  const honest = new InProcessAnalyzer();
  return {
    inspector: {
      inspectRpm: async (target) => {
        const inspected = await honest.inspectRpm(target);
        return Object.assign(inspected, { parsed: alter(inspected.parsed) });
      },
    },
    analyzer: {
      inspect: honest.inspect.bind(honest),
      parse: async (target) => alter(await honest.parse(target)),
    },
  };
}

function withIndex(parsed: ParsedPackage, patch: Partial<RpmIndex>): ParsedPackage {
  if (parsed.index?.format !== 'rpm') throw new Error('index rpm attendu');
  return { ...parsed, index: { ...parsed.index, ...patch } };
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

describe('SEC-25 : ce qui est publié est ce qui a été approuvé, même si les workers mentent', () => {
  it.each<[string, (parsed: ParsedPackage) => ParsedPackage]>([
    ['control', (parsed) => ({ ...parsed, control: { ...parsed.control, Ajout: 'x' } })],
    ['files', (parsed) => ({ ...parsed, files: [...(parsed.files ?? []), '/usr/bin/sudo'] })],
    ['index', (parsed) => withIndex(parsed, { buildTime: 1 })],
  ])('inspection et relecture altérées à l identique (%s) : échec nommé, sans signature', async (part, alter) => {
    const { id, original } = await fx.approve();
    expect(await fx.runJob(id, lyingWorkers(alter))).toBeNull();
    expectRefused(id, original);
    expect(fx.signer.signatures).toBe(0);
    const [audit] = fx.audits('pkg.resign.failed');
    expect(audit).toMatchObject({ code: 'RESIGN_METADATA_CHANGED', final: true });
    expect(audit?.['reason']).toContain(`(${part})`);
    expect(audit?.['reason']).toContain('analyseur mis à jour');
  });

  it('une relecture seule altérée est refusée aussi', async () => {
    const { id, original } = await fx.approve();
    const { analyzer } = lyingWorkers((parsed) => withIndex(parsed, { buildTime: 1 }));
    expect(await fx.runJob(id, { analyzer })).toBeNull();
    expectRefused(id, original);
    expect(fx.resignature(id)?.lastError).toBe('RESIGN_METADATA_CHANGED');
  });

  it('taille, empreintes et place de l en-tête ne viennent pas de la relecture', async () => {
    const { id } = await fx.approve();
    const { analyzer } = lyingWorkers((parsed) => ({
      ...withIndex(parsed, { headerRange: { start: 1, end: 2 } }),
      size: 1,
      digests: { ...parsed.digests, md5: '0'.repeat(32), sha1: '0'.repeat(40), sha512: '0'.repeat(128) },
    }));
    expect(await fx.runJob(id, { analyzer })).toBeNull();
    const { artifact } = fx.package(id);
    const bytes = await contentOf(fx.blobs.read(artifact));
    const row = fx.db.prepare('SELECT size, md5, sha1, sha512 FROM artifact WHERE sha256 = ?').get(artifact);
    const hash = (algorithm: string) => createHash(algorithm).update(bytes).digest('hex');
    expect(row).toEqual({ size: bytes.length, md5: hash('md5'), sha1: hash('sha1'), sha512: hash('sha512') });
    const { start } = fx.metadata(id).index.headerRange;
    expect(bytes.subarray(start, start + 3).toString('hex')).toBe('8eade8');
  });
});

describe('SEC-25 : un blob altéré en cours de route n est jamais retenu', () => {
  const LEAD_NAME_OFFSET = 10;

  it('enregistré sous une autre empreinte que celle du contenu prouvé', async () => {
    const { id, original } = await fx.approve();
    let expected: Uint8Array = new Uint8Array();
    let storedAs = '';
    const blobs = blobsWith({
      write: async (source, options) => {
        expected = await contentOf(source);
        const altered = Buffer.from(expected);
        altered[altered.length - 1] = (altered.at(-1) ?? 0) ^ 1;
        async function* body() {
          yield altered;
        }
        const stored = await fx.blobs.write(body(), options);
        storedAs = stored.sha256;
        return stored;
      },
      source: (sha, size) => (sha === storedAs ? new BufferSource(expected) : fx.blobs.source(sha, size)),
    });
    expect(await fx.runJob(id, { blobs })).toBeNull();
    expectRefused(id, original);
    expect(fx.resignature(id)?.lastError).toBe('BLOB_CORRUPT');
  });

  it('entre l écriture et la preuve', async () => {
    const { id, original } = await fx.approve();
    const blobs = blobsWith({
      write: async (source, options) => {
        const stored = await fx.blobs.write(source, options);
        fx.blobs.corrupt(stored.sha256, LEAD_NAME_OFFSET);
        return stored;
      },
    });
    expect(await fx.runJob(id, { blobs })).toBeNull();
    expectRefused(id, original);
    expect(fx.resignature(id)?.lastError).toBe('FORMAT_INVALID');
  });

  it('entre la preuve et la relecture, sur un octet que la lecture ignore', async () => {
    const { id, original } = await fx.approve();
    const honest = new InProcessAnalyzer();
    const analyzer: ResignDeps['analyzer'] = {
      inspect: honest.inspect.bind(honest),
      parse: async (target) => {
        const sha = basename(target.path);
        fx.blobs.corrupt(sha, LEAD_NAME_OFFSET);
        return honest.parse({ ...target, path: fx.blobs.filePath(sha) });
      },
    };
    expect(await fx.runJob(id, { analyzer })).toBeNull();
    expectRefused(id, original);
    expect(fx.resignature(id)?.lastError).toBe('BLOB_CORRUPT');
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
