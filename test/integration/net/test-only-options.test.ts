import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { REPO_ROOT } from '#test/helpers/run-script.js';

// Les options de createOutboundHttp (résolveur, adresses joignables, autorité de certification) n'existent
// que pour les tests : le code livré appelle le client sans option, donc avec la garde SSRF, le DNS du
// système et le magasin de certificats de Node. De même, les faits KEV et EPSS bruts (`vulnEnrichment`) ne sont
// lus que par `enrichVulnerabilities`, qui applique l'âge maximal des flux.

const NET_DIR = 'src/infra/net/';

const shippedFiles = readdirSync(join(REPO_ROOT, 'src'), { recursive: true, withFileTypes: true })
  .filter((entry) => entry.isFile() && /\.tsx?$/.test(entry.name))
  .map((entry) => join(entry.parentPath, entry.name).slice(REPO_ROOT.length + 1))
  .filter((path) => !path.startsWith(NET_DIR));

const readRepoFile = (path: string) => readFileSync(join(REPO_ROOT, path), 'utf8');

describe('options de test du client sortant', () => {
  it('le code livré appelle createOutboundHttp sans option', () => {
    const offenders = shippedFiles.filter((path) => /createOutboundHttp\s*\((?!\s*\))/.test(readRepoFile(path)));
    expect(offenders).toEqual([]);
  });

  it('le code livré ne nomme pas les options réservées aux tests', () => {
    const offenders = shippedFiles.filter((path) =>
      /\bisAllowedAddress\b|OutboundHttpOptions/.test(readRepoFile(path)),
    );
    expect(offenders).toEqual([]);
  });

  it('seul l enrichissement avec âge maximal lit les faits KEV et EPSS bruts', () => {
    const offenders = shippedFiles.filter(
      (path) =>
        /\bvulnEnrichment\b/.test(readRepoFile(path)) &&
        path !== 'src/infra/db/repos/feeds.ts' &&
        path !== 'src/modules/scan/feeds/enrichment.ts',
    );
    expect(offenders).toEqual([]);
  });

  it('le contrôle voit bien les appels du code livré', () => {
    const callers = shippedFiles.filter((path) => readRepoFile(path).includes('createOutboundHttp('));
    expect(callers).toContain('src/cli/commands/serve-services.ts');
  });
});
