import { afterEach, describe, expect, it, vi } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import type { PackageFormatName } from '#domain/package.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { PACKAGE_FORMATS } from '#formats/registry.js';
import { CANARY_SAMPLES } from '#scan/canary/samples.js';
import { CANARY_RETRY_MS, ClamavCanary } from '#scan/clamav-canary.js';
import type { MalwareScanner, MalwareVerdict } from '#scan/types.js';
import { testDeps } from '#test/helpers/deps.js';
import { eicar } from '#test/helpers/malware-samples.js';

// Canari ClamAV (SEC-14) : un échantillon piégé de chaque format passe par le lecteur du format et par
// l'antivirus ; le flux qui cache le fichier de test doit revenir FOUND. Sinon l'antivirus est déclaré
// dégradé (journal `clamav.canary.failed`) jusqu'au prochain canari complet réussi (`clamav.canary.recovered`).

const FORMATS: readonly PackageFormatName[] = ['deb', 'rpm', 'apk'];
const EICAR = Buffer.from(eicar());
const INTERVAL_MS = 15 * 60_000;

async function collect(data: AsyncIterable<Uint8Array>): Promise<Buffer> {
  const parts: Buffer[] = [];
  for await (const chunk of data) parts.push(Buffer.from(chunk));
  return Buffer.concat(parts);
}

/** Flux décompressé qui cache le fichier de test dans l'échantillon d'un format. */
async function trappedContent(format: PackageFormatName): Promise<Buffer> {
  const sample = CANARY_SAMPLES[format]();
  const source = new BufferSource(sample.bytes);
  for await (const stream of PACKAGE_FORMATS[format].innerStreams(source, { limits: DEFAULT_LIMITS })) {
    const content = await collect(stream.data);
    if (stream.name === sample.trappedStream) return content;
  }
  throw new Error(`flux piégé absent (${format})`);
}

interface FakeClamd extends MalwareScanner {
  scans: number;
}

/** clamd qui trouve le fichier de test n'importe où dans le flux (tar et cpio ouverts), sauf dans `blind`. */
function fakeClamd(options: { blind?: Buffer[]; fail?: string; found?: (content: Buffer) => boolean } = {}) {
  const clamd: FakeClamd = {
    scans: 0,
    async scan(data): Promise<MalwareVerdict> {
      clamd.scans++;
      const content = await collect(data);
      if (options.fail !== undefined) throw new LockmasterError(options.fail, 'clamd en échec');
      const isBlind = (options.blind ?? []).some((blind) => blind.equals(content));
      const detects = options.found ?? ((bytes: Buffer) => bytes.includes(EICAR));
      if (!isBlind && detects(content)) return { status: 'found', signature: 'Eicar-Test-Signature' };
      return { status: 'clean' };
    },
    health: async () => {},
    signatureVersion: async () => ({ engine: 'fake', databaseVersion: 1, databaseDate: new Date() }),
  };
  return clamd;
}

function canaryWith(scanner: MalwareScanner, limits = { check: async () => {}, generation: () => 0 }) {
  const deps = testDeps();
  const clock = { now: () => new Date() };
  const canary = new ClamavCanary({ scanner, limits, intervalMs: INTERVAL_MS, clock, logger: deps.logger });
  return { canary, logs: deps.logs };
}

function events(logs: ReturnType<typeof testDeps>['logs'], event: string) {
  return logs.lines.filter((line) => line['event'] === event);
}

const running: ClamavCanary[] = [];
afterEach(async () => {
  vi.useRealTimers();
  for (const canary of running.splice(0)) await canary.stop();
});

describe('canari ClamAV', () => {
  it('n est pas réussi avant son premier passage', () => {
    const { canary } = canaryWith(fakeClamd());
    expect(canary.passed()).toBe(false);
    expect(canary.state()).toBe('pending');
  });

  it('réussit quand le flux piégé de chaque format revient FOUND', async () => {
    const { canary, logs } = canaryWith(fakeClamd());
    await canary.run();
    expect(canary.passed()).toBe(true);
    expect(canary.state()).toBe('passed');
    expect(events(logs, 'clamav.canary.passed')).toHaveLength(1);
    expect(events(logs, 'clamav.canary.failed')).toEqual([]);
  });

  it.each(FORMATS)('est en échec quand le flux piégé du format %s revient OK', async (format) => {
    const { canary, logs } = canaryWith(fakeClamd({ blind: [await trappedContent(format)] }));
    await canary.run();
    expect(canary.passed()).toBe(false);
    expect(canary.state()).toBe('failed');
    const failures = events(logs, 'clamav.canary.failed');
    expect(failures).toEqual([expect.objectContaining({ format, code: 'CLAMAV_CANARY_NOT_DETECTED' })]);
    expect(logs.text()).not.toContain('EICAR');
  });

  it('est en échec quand seul le fichier brut revient FOUND, pas le flux interne piégé', async () => {
    const raws = FORMATS.map((format) => Buffer.from(CANARY_SAMPLES[format]().bytes));
    const clamd = fakeClamd({ found: (content) => raws.some((raw) => raw.equals(content)) });
    const { canary, logs } = canaryWith(clamd);
    await canary.run();
    expect(canary.passed()).toBe(false);
    expect(events(logs, 'clamav.canary.failed')).toHaveLength(FORMATS.length);
  });

  it.each(['CLAMAV_UNAVAILABLE', 'CLAMAV_TIMEOUT', 'CLAMAV_LIMITS_UNVERIFIED'])(
    'est en échec quand clamd lève %s, avec ce code au journal',
    async (code) => {
      const { canary, logs } = canaryWith(fakeClamd({ fail: code }));
      await canary.run();
      expect(canary.passed()).toBe(false);
      const failures = events(logs, 'clamav.canary.failed');
      expect(failures.map((line) => [line['format'], line['code']])).toEqual(FORMATS.map((format) => [format, code]));
    },
  );

  it('revient à la normale dès qu un canari complet réussit', async () => {
    const blind = [await trappedContent('rpm')];
    const clamd = fakeClamd({ blind });
    const { canary, logs } = canaryWith(clamd);
    await canary.run();
    expect(canary.passed()).toBe(false);
    blind.length = 0;
    await canary.run();
    expect(canary.passed()).toBe(true);
    expect(events(logs, 'clamav.canary.recovered')).toHaveLength(1);
  });

  it('retombe en échec dès qu un canari échoue après une réussite', async () => {
    const blind: Buffer[] = [];
    const { canary } = canaryWith(fakeClamd({ blind }));
    await canary.run();
    expect(canary.passed()).toBe(true);
    blind.push(await trappedContent('apk'));
    await canary.run();
    expect(canary.passed()).toBe(false);
  });

  it('n est plus réussi quand la preuve des limites change (clamd redémarré, base changée), jusqu au passage suivant', async () => {
    let generation = 1;
    const { canary } = canaryWith(fakeClamd(), { check: async () => {}, generation: () => generation });
    await canary.run();
    expect(canary.passed()).toBe(true);
    generation = 2;
    expect(canary.passed()).toBe(false);
    await canary.run();
    expect(canary.passed()).toBe(true);
  });

  it('ne change d époque qu en devenant réussi : un passage réussi de routine la garde', async () => {
    let generation = 1;
    const blind: Buffer[] = [];
    const { canary } = canaryWith(fakeClamd({ blind }), { check: async () => {}, generation: () => generation });
    await canary.run();
    const first = canary.epoch();
    await canary.run();
    expect(canary.epoch()).toBe(first);
    blind.push(await trappedContent('deb'));
    await canary.run();
    blind.length = 0;
    await canary.run();
    const second = canary.epoch();
    expect(second).not.toBe(first);
    generation = 2;
    await canary.run();
    expect(canary.epoch()).not.toBe(second);
  });

  it('relance un passage dans les 30 s quand la preuve des limites change', async () => {
    vi.useFakeTimers();
    let generation = 1;
    const clamd = fakeClamd();
    const { canary } = canaryWith(clamd, { check: async () => {}, generation: () => generation });
    running.push(canary);
    canary.start();
    await vi.waitFor(() => expect(canary.passed()).toBe(true));
    const afterFirst = clamd.scans;
    generation = 2;
    expect(canary.passed()).toBe(false);
    await vi.advanceTimersByTimeAsync(CANARY_RETRY_MS);
    await vi.waitFor(() => expect(canary.passed()).toBe(true));
    expect(clamd.scans).toBeGreaterThan(afterFirst);
  });

  it('passe la sonde des limites de clamd avant les échantillons', async () => {
    const order: string[] = [];
    const clamd = fakeClamd();
    const scan = clamd.scan.bind(clamd);
    clamd.scan = async (data, signal) => {
      order.push('scan');
      return scan(data, signal);
    };
    const { canary } = canaryWith(clamd, { check: async () => void order.push('limits'), generation: () => 0 });
    await canary.run();
    expect(order[0]).toBe('limits');
    expect(order.slice(1).every((step) => step === 'scan')).toBe(true);
  });

  it('ne lance jamais deux canaris en même temps', async () => {
    const clamd = fakeClamd();
    const { canary } = canaryWith(clamd);
    await canary.run();
    const perRun = clamd.scans;
    clamd.scans = 0;
    await Promise.all([canary.run(), canary.run()]);
    expect(clamd.scans).toBe(perRun);
  });

  it('se relance à canary_interval après une réussite, toutes les 30 s après un échec', async () => {
    vi.useFakeTimers();
    const blind = [await trappedContent('deb')];
    const clamd = fakeClamd({ blind });
    const { canary } = canaryWith(clamd);
    running.push(canary);
    canary.start();
    await vi.waitFor(() => expect(canary.state()).toBe('failed'));
    const afterFirst = clamd.scans;
    expect(CANARY_RETRY_MS).toBe(30_000);
    blind.length = 0;
    await vi.advanceTimersByTimeAsync(CANARY_RETRY_MS);
    await vi.waitFor(() => expect(canary.passed()).toBe(true));
    const afterSecond = clamd.scans;
    expect(afterSecond).toBeGreaterThan(afterFirst);
    await vi.advanceTimersByTimeAsync(CANARY_RETRY_MS);
    expect(clamd.scans).toBe(afterSecond);
    await vi.advanceTimersByTimeAsync(INTERVAL_MS);
    await vi.waitFor(() => expect(clamd.scans).toBeGreaterThan(afterSecond));
  });

  it('repart dans les 30 s si l horloge recule après un passage réussi', async () => {
    vi.useFakeTimers();
    const clamd = fakeClamd();
    const { canary } = canaryWith(clamd);
    running.push(canary);
    canary.start();
    await vi.waitFor(() => expect(canary.passed()).toBe(true));
    const afterFirst = clamd.scans;
    vi.setSystemTime(Date.now() - 24 * 3600 * 1000);
    await vi.advanceTimersByTimeAsync(CANARY_RETRY_MS);
    await vi.waitFor(() => expect(clamd.scans).toBeGreaterThan(afterFirst));
  });

  it('s arrête proprement : le canari en cours est annulé et aucun autre ne part', async () => {
    let release: () => void = () => {};
    const blocked = new Promise<void>((resolve) => {
      release = resolve;
    });
    const clamd = fakeClamd();
    const { canary } = canaryWith(clamd, { check: () => blocked, generation: () => 0 });
    canary.start();
    const stopping = canary.stop();
    release();
    await stopping;
    expect(clamd.scans).toBe(0);
    expect(canary.passed()).toBe(false);
    await canary.run();
    expect(clamd.scans).toBe(0);
  });
});
