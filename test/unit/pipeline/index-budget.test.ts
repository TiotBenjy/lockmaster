import { describe, expect, it } from 'vitest';
import type { IndexCosts } from '#domain/index-budget.types.js';
import { MAX_INDEX_RESOLUTION_COST } from '#formats/apk/index-builder.js';
import { FORMAT_RULES } from '#pipeline/format-rules/registry.js';
import { assertWithinBudgets, findBudgetOverrun } from '#pipeline/index-budget.js';
import type { ChannelIndexUsage, IndexCandidate, TargetChannel } from '#pipeline/index-budget.types.js';
import { describeChannelIndexUsageContract } from '#test/contracts/channel-index-usage.contract.js';
import { FakeChannelIndexUsage } from '#test/fakes/channel-index-usage.js';

// Budgets d'un canal (docs/09 §M5) : ce qu'un paquet ajoute, comparé à ce que coûtent déjà ses voisins d'index.

describeChannelIndexUsageContract(() => {
  const usage = new FakeChannelIndexUsage();
  return { usage, list: (channelId, pkg) => usage.list(channelId, pkg) };
});

const MIB = 1024 * 1024;
const APK: TargetChannel = { id: 'c-apk', name: 'stable', repo: { format: 'apk', archs: ['x86_64', 'aarch64'] } };
const RPM: TargetChannel = { id: 'c-rpm', name: 'stable', repo: { format: 'rpm', archs: ['x86_64', 'aarch64'] } };

let counter = 0;
function pkg(name: string, costs: IndexCosts, arch = 'x86_64'): IndexCandidate {
  counter += 1;
  return { packageId: `paquet-${counter}`, name, arch, costs };
}
const apk = (name: string, costs: IndexCosts, arch?: string) =>
  pkg(name, { 'apk-resolution': 0, 'apk-directoryless': 0, ...costs }, arch);
const directoryless = (name: string, arch?: string) => apk(name, { 'apk-directoryless': 1 }, arch);

function usageOf(channel: TargetChannel, listed: readonly IndexCandidate[]): FakeChannelIndexUsage {
  const usage = new FakeChannelIndexUsage();
  for (const item of listed) usage.list(channel.id, item);
  return usage;
}
const names = (count: number, arch?: string) =>
  Array.from({ length: count }, (_, index) => directoryless(`acme-${index}`, arch));

describe('budget de paquets apk sans dossier', () => {
  it('admet seize noms et refuse le dix-septième', () => {
    expect(findBudgetOverrun(usageOf(APK, names(15)), APK, directoryless('acme-x'))).toBeNull();
    expect(findBudgetOverrun(usageOf(APK, names(16)), APK, directoryless('acme-x'))).toMatchObject({
      budget: { kind: 'apk-directoryless', limit: 16 },
      channel: 'stable',
      arch: 'x86_64',
      used: 16,
      cost: 1,
    });
  });

  it('admet une autre version d un nom déjà compté, et un paquet à dossier', () => {
    const usage = usageOf(APK, names(16));
    expect(findBudgetOverrun(usage, APK, directoryless('acme-3'))).toBeNull();
    expect(findBudgetOverrun(usage, APK, apk('acme-x', {}))).toBeNull();
  });

  it('admet une nouvelle version d un nom déjà compté, même dans un canal au-dessus de la limite', () => {
    const overfull = usageOf(APK, names(20));
    expect(findBudgetOverrun(overfull, APK, directoryless('acme-3'))).toBeNull();
    expect(findBudgetOverrun(overfull, APK, directoryless('acme-x'))).toMatchObject({ used: 20 });
    // Dans l'index aarch64, le nom n'est pas encore compté.
    expect(findBudgetOverrun(usageOf(APK, names(20, 'aarch64')), APK, directoryless('acme-3', 'noarch'))).toBeNull();
    const both = usageOf(APK, [...names(20, 'aarch64'), directoryless('acme-x')]);
    expect(findBudgetOverrun(both, APK, directoryless('acme-x', 'noarch'))?.arch).toBe('aarch64');
  });

  it('compte un paquet noarch dans l index de chaque architecture', () => {
    const noarch = usageOf(APK, names(16, 'noarch'));
    expect(findBudgetOverrun(noarch, APK, directoryless('acme-x', 'aarch64'))?.arch).toBe('aarch64');
    const onlyArm = usageOf(APK, names(16, 'aarch64'));
    expect(findBudgetOverrun(onlyArm, APK, directoryless('acme-x', 'x86_64'))).toBeNull();
    expect(findBudgetOverrun(onlyArm, APK, directoryless('acme-x', 'noarch'))?.arch).toBe('aarch64');
  });
});

describe('budgets additionnés', () => {
  it('borne la résolution apk à 4 194 304 paires par index', () => {
    const usage = usageOf(APK, [apk('acme-a', { 'apk-resolution': 4_194_000 })]);
    expect(findBudgetOverrun(usage, APK, apk('acme-b', { 'apk-resolution': 304 }))).toBeNull();
    expect(findBudgetOverrun(usage, APK, apk('acme-b', { 'apk-resolution': 305 }))?.budget.kind).toBe('apk-resolution');
  });

  it('borne la résolution apk au seuil que la publication signale', () => {
    const limits = FORMAT_RULES.apk.indexBudgets.filter(({ kind }) => kind === 'apk-resolution');
    expect(limits).toEqual([{ kind: 'apk-resolution', limit: MAX_INDEX_RESOLUTION_COST, counting: 'sum' }]);
    expect(MAX_INDEX_RESOLUTION_COST).toBe(4_194_304);
  });

  it('borne l index rpm à 512 Mio par architecture', () => {
    const bytes = (count: number) => ({ 'rpm-index-bytes': count });
    const usage = usageOf(RPM, [pkg('acme-a', bytes(500 * MIB))]);
    expect(findBudgetOverrun(usage, RPM, pkg('acme-b', bytes(12 * MIB)))).toBeNull();
    expect(findBudgetOverrun(usage, RPM, pkg('acme-b', bytes(12 * MIB + 1)))).not.toBeNull();
    expect(findBudgetOverrun(usage, RPM, pkg('acme-b', bytes(12 * MIB + 1), 'aarch64'))).toBeNull();
  });

  it('n impose aucun budget à un dépôt deb', () => {
    const deb: TargetChannel = { id: 'c-deb', name: 'stable', repo: { format: 'deb', archs: ['amd64'] } };
    expect(findBudgetOverrun(new FakeChannelIndexUsage(), deb, pkg('acme-a', {}, 'amd64'))).toBeNull();
  });
});

describe('refus', () => {
  it('dit à l opérateur ce qui déborde et comment faire entrer le paquet', () => {
    const usage = usageOf(APK, names(16));
    const refused = () => assertWithinBudgets(usage, APK, directoryless('acme-x'));
    expect(refused).toThrow(expect.objectContaining({ code: 'CHANNEL_BUDGET_EXCEEDED' }));
    expect(refused).toThrow(
      /stable plein pour x86_64 : 16 \+ 1 dépasse 16 \(paquets sans dossier.*en revue tant que d'autres paquets n'ont pas été retirés du canal/,
    );
  });

  it('refuse un candidat dont un coût manque, plutôt que de le tenir pour nul', () => {
    const incomplete = pkg('acme-x', { 'apk-resolution': 0 });
    expect(() => findBudgetOverrun(new FakeChannelIndexUsage(), APK, incomplete)).toThrow(
      expect.objectContaining({ code: 'INDEX_COST_UNKNOWN' }),
    );
  });

  it.each([Number.NaN, -1, 0.5, Number.POSITIVE_INFINITY, 2 ** 53])('refuse un coût de %d', (cost) => {
    const invalid = apk('acme-x', { 'apk-resolution': cost });
    expect(() => findBudgetOverrun(new FakeChannelIndexUsage(), APK, invalid)).toThrow(
      expect.objectContaining({ code: 'INDEX_COST_UNKNOWN' }),
    );
  });

  // Comparé à une limite, NaN rend toujours faux : tout passerait.
  it.each([Number.NaN, -1, 0.5, 2 ** 53])('refuse un total de %d pour le canal', (total) => {
    const usage: ChannelIndexUsage = { usage: () => total, countsName: () => false };
    expect(() => findBudgetOverrun(usage, APK, directoryless('acme-x'))).toThrow(
      expect.objectContaining({ code: 'INDEX_COST_UNKNOWN' }),
    );
  });
});
