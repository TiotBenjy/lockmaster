import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Db } from '#db/connection.js';
import type { SetupClient } from '#domain/client-setup.types.js';
import type { RepoFormat } from '#domain/signing-key.js';
import { repositoryClientSetup } from '#repos/client-setup.js';
import type { RepositoryClientSetup } from '#repos/client-setup.types.js';
import { addRepository, emptyDatabase, repositoryOf } from '#test/helpers/client-setup.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// SEC-03 (et SEC-02 côté clients) : les instructions de configuration, pour les trois formats et pour un
// dépôt public ou privé, n'utilisent que des clés locales, affichent l'empreinte de la clé active, ne
// téléchargent jamais la clé et ne désactivent aucune vérification ; le dépôt est toujours épinglé.

const PUBLIC_URL = 'https://repo.example.com';
const CASES: [RepoFormat, SetupClient, boolean][] = [
  ['deb', 'apt', true],
  ['deb', 'apt', false],
  ['rpm', 'dnf', true],
  ['rpm', 'dnf', false],
  ['apk', 'apk', true],
  ['apk', 'apk', false],
];

/** Options qui désactivent une vérification de signature, d'expiration ou de TLS. */
const DISABLING_FLAGS = [
  /trusted\s*[:=]\s*yes/i,
  /check-valid-until/i,
  /allow-(untrusted|insecure|unauthenticated|weak|downgrade)/i,
  /(repo_|localpkg_)?gpgcheck\s*=\s*(0|no|false)/i,
  /nogpgcheck/i,
  /sslverify/i,
  /verify-(peer|host)/i,
  /--force/i,
  /--insecure/i,
];
const DOWNLOAD_TOOLS = /\b(curl|wget|fetch|scp|rsync|apt-key|recv-keys?|keyserver)\b/i;

let signer: TestSigner;
let db: Db;
const fingerprints = new Map<string, string>();
const repoNameOf = (format: RepoFormat, isPublic: boolean) => `${format}-${isPublic ? 'public' : 'prive'}`;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
  db = emptyDatabase();
  for (const [format, , isPublic] of CASES) {
    const name = repoNameOf(format, isPublic);
    const created = await addRepository(db, signer, repositoryOf(format, { name, public: isPublic }));
    fingerprints.set(name, created.fingerprint);
  }
});
afterAll(async () => {
  db.close();
  await signer.stop();
});

function setupOf(format: RepoFormat, client: SetupClient, isPublic: boolean): Promise<RepositoryClientSetup> {
  const endpoints = [{ name: 'principal', publicUrl: PUBLIC_URL }];
  return repositoryClientSetup({ db, endpoints }, { repoName: repoNameOf(format, isPublic), client });
}

const contentOf = (setup: RepositoryClientSetup, purpose: string) =>
  setup.files.find((file) => file.purpose === purpose)?.content ?? '';

describe.each(CASES)('SEC-03 configuration client %s (%s, public : %s)', (format, client, isPublic) => {
  it('SEC-03 la clé est un fichier local, celui que la configuration désigne', async () => {
    const setup = await setupOf(format, client, isPublic);
    const keyFile = setup.files.find((file) => file.purpose === 'key');
    expect(keyFile?.path).toBe(setup.key.path);
    expect(keyFile?.content).toContain('PUBLIC KEY');
    const repository = contentOf(setup, 'repository');
    if (client === 'apt') expect(repository).toContain(`\nSigned-By: ${setup.key.path}\n`);
    if (client === 'dnf') expect(repository.match(/^gpgkey=.*$/gm)).toEqual([`gpgkey=file://${setup.key.path}`]);
    if (client === 'apk') expect(setup.key.path).toMatch(/^\/etc\/apk\/keys\/[^/]+\.rsa\.pub$/);
  });

  it('SEC-03 l empreinte de la clé active est affichée avec sa commande de vérification', async () => {
    const setup = await setupOf(format, client, isPublic);
    const expected = fingerprints.get(setup.repo);
    expect(setup.key.fingerprint).toBe(expected);
    expect(setup.key.displayedFingerprint.replaceAll(' ', '').toLowerCase()).toBe(expected);
    expect(setup.commands[0]).toEqual({ purpose: 'verify-key', command: setup.key.verifyCommand });
    expect(setup.key.verifyCommand).toContain(setup.key.path);
    expect(setup.warnings.map((warning) => warning.code)).toContain('KEY_OUT_OF_BAND');
  });

  it('SEC-03 aucune instruction ne télécharge une clé', async () => {
    const setup = await setupOf(format, client, isPublic);
    const rendered = JSON.stringify(setup);
    expect(rendered).not.toMatch(/https?:\/\/[^\s"]*\/keys\//);
    for (const { command } of setup.commands) {
      expect(command).not.toMatch(/https?:/);
      expect(command).not.toMatch(DOWNLOAD_TOOLS);
    }
    // Les seules URL rendues sont celles du dépôt lui-même.
    const section = { deb: 'apt', rpm: 'rpm', apk: 'apk' }[format];
    const urls = rendered.match(/https?:\/\/[^\s"\\]+/g) ?? [];
    expect(urls.length).toBeGreaterThan(0);
    for (const url of urls) {
      expect(url).toMatch(new RegExp(`^https://([A-Z_]+:[A-Z_]+@)?repo\\.example\\.com/${section}/${setup.repo}(/|$)`));
    }
  });

  it('SEC-03 aucune vérification n est désactivée', async () => {
    const setup = await setupOf(format, client, isPublic);
    const rendered = JSON.stringify(setup);
    for (const flag of DISABLING_FLAGS) expect(rendered).not.toMatch(flag);
    if (client === 'dnf') {
      const repository = contentOf(setup, 'repository');
      expect(repository).toContain('\ngpgcheck=1\n');
      expect(repository).toContain('\nrepo_gpgcheck=1\n');
    }
  });

  it('SEC-02 le dépôt est épinglé à ses noms ou à son étiquette', async () => {
    const setup = await setupOf(format, client, isPublic);
    if (client === 'apt') {
      const [general, owned] = contentOf(setup, 'pinning').split('\n\n');
      expect(general).toBe(
        `Package: *\nPin: release o=lockmaster-${setup.repo},l=lockmaster-${setup.repo} *\nPin-Priority: 100`,
      );
      expect(owned).toContain('Package: acme-* libacme1\n');
      // apt ignore sans erreur un fichier de préférences d'une autre extension.
      expect(setup.files.find((file) => file.purpose === 'pinning')?.path).toMatch(/\.pref$/);
    }
    if (client === 'dnf')
      expect(contentOf(setup, 'repository')).toContain('\nincludepkgs=acme-* libacme1\nexcludepkgs=acme\n');
    if (client === 'apk')
      expect(contentOf(setup, 'repository')).toMatch(new RegExp(`^@${setup.repo} https://\\S+\\n$`));
  });

  it('SEC-03 les identifiants d un dépôt privé sont des marqueurs, dans un fichier 0600', async () => {
    const setup = await setupOf(format, client, isPublic);
    const withCredentials = setup.files.filter((file) => file.content.includes('REMPLACER_SECRET'));
    expect(withCredentials).toHaveLength(isPublic ? 0 : 1);
    for (const file of withCredentials) expect(file.mode).toBe('0600');
  });
});
