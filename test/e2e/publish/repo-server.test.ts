// Comportement du serveur de dépôt nginx (deploy/nginx/lockmaster-repo*.conf, ADR-0003, ADR-0008) sur une
// arborescence statique écrite à la main, sans application ni apt : marqueurs de dépôt public, dépôt
// privé, fichiers cachés, liens symboliques de génération, redirection HTTP.

import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { checkNginxConfiguration, startRepoServer } from '../support/repo-server.js';
import type { RepoServer } from '../support/repo-server.types.js';

const SETUP_TIMEOUT = 180_000;
const DEPLOY = join(import.meta.dirname, '../../../deploy/nginx');
// Tiré à chaque exécution : aucun mot de passe, même de test, n'est écrit dans le code.
const PRIVATE_REPO_PASSWORD = randomBytes(18).toString('base64url');
const WRONG_PASSWORD = randomBytes(18).toString('base64url');

function writeTreeFile(path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o755 });
  writeFileSync(path, content, { mode: 0o644 });
}

/** Ligne htpasswd au format crypt `$6$` exigé par nginx (invariant 6). */
function htpasswdLine(user: string, password: string): string {
  const hash = execFileSync('openssl', ['passwd', '-6', '-salt', 'abcdefgh01234567', '-stdin'], {
    input: password,
    encoding: 'utf8',
  });
  return `${user}:${hash.trim()}\n`;
}

/**
 * Arborescence de cible d'ADR-0003 : un dépôt public, un dépôt privé avec htpasswd, un dépôt privé sans
 * htpasswd, une génération active reliée par un lien relatif, des fichiers cachés et des liens hostiles.
 */
function buildTree(root: string): void {
  const apt = join(root, 'public/apt');
  writeTreeFile(join(root, 'public/keys/lockmaster.gpg'), 'cle-publique');
  writeTreeFile(join(root, 'public/.lockmaster-target.json'), '{"secret":true}');
  writeTreeFile(join(root, 'private/public-repos/pub'), '');
  writeTreeFile(join(root, 'private/htpasswd/priv.htpasswd'), htpasswdLine('client', PRIVATE_REPO_PASSWORD));

  writeTreeFile(join(apt, 'pub/pool/main/h/hello/hello.deb'), 'contenu-du-paquet');
  writeTreeFile(join(apt, 'pub/_gen/stable/000001/InRelease'), 'release-000001');
  mkdirSync(join(apt, 'pub/dists'), { recursive: true });
  symlinkSync('../_gen/stable/000001', join(apt, 'pub/dists/stable'));
  writeTreeFile(join(apt, 'pub/.tmp-x'), 'temporaire');
  writeTreeFile(join(apt, 'pub/pool/.tmp-y'), 'temporaire');
  writeTreeFile(join(apt, 'pub/.lockmaster-target.json'), '{}');

  writeTreeFile(join(apt, 'priv/pool/hello.deb'), 'paquet-prive');
  writeTreeFile(join(apt, 'orphan/pool/hello.deb'), 'sans-htpasswd');

  symlinkSync('/etc/passwd', join(apt, 'pub/leak-file'));
  symlinkSync('/etc', join(apt, 'pub/leak-dir'));
}

describe('serveur de dépôt nginx', () => {
  let root: string;
  let server: RepoServer;

  beforeAll(async () => {
    root = mkdtempSync(join(tmpdir(), 'lockmaster-e2e-tree-'));
    chmodSync(root, 0o755);
    buildTree(root);
    server = await startRepoServer({ root });
  }, SETUP_TIMEOUT);

  afterAll(async () => {
    await server?.stop();
    if (root !== undefined) rmSync(root, { recursive: true, force: true });
  });

  describe('dépôt public (marqueur private/public-repos/<repo>)', () => {
    it('sert un fichier de pool sans identifiants', async () => {
      const response = await server.https('/apt/pub/pool/main/h/hello/hello.deb');
      expect(response.status).toBe(200);
      expect(response.body).toBe('contenu-du-paquet');
      expect(response.headers['x-content-type-options']).toBe('nosniff');
      expect(response.headers['strict-transport-security']).toBeDefined();
    });

    it('suit le lien relatif dists/stable vers la génération', async () => {
      const response = await server.https('/apt/pub/dists/stable/InRelease');
      expect(response.status).toBe(200);
      expect(response.body).toBe('release-000001');
      expect(response.headers['cache-control']).toContain('no-cache');
    });

    it('sert les clés publiques', async () => {
      const response = await server.https('/keys/lockmaster.gpg');
      expect(response.status).toBe(200);
      expect(response.body).toBe('cle-publique');
    });
  });

  describe('dépôt privé (pas de marqueur)', () => {
    it('refuse sans identifiants (401)', async () => {
      const response = await server.https('/apt/priv/pool/hello.deb');
      expect(response.status).toBe(401);
      expect(response.headers['www-authenticate']).toContain('Basic');
      expect(response.body).not.toContain('paquet-prive');
    });

    it('refuse un mauvais mot de passe', async () => {
      const response = await server.https('/apt/priv/pool/hello.deb', {
        basicAuth: { user: 'client', password: WRONG_PASSWORD },
      });
      expect(response.status).toBe(401);
    });

    it('sert avec les bons identifiants, en cache « private »', async () => {
      const response = await server.https('/apt/priv/pool/hello.deb', {
        basicAuth: { user: 'client', password: PRIVATE_REPO_PASSWORD },
      });
      expect(response.status).toBe(200);
      expect(response.body).toBe('paquet-prive');
      expect(response.headers['cache-control']).toContain('private');
    });

    it('ne sert rien si le fichier htpasswd manque (fail closed)', async () => {
      const response = await server.https('/apt/orphan/pool/hello.deb', {
        basicAuth: { user: 'client', password: PRIVATE_REPO_PASSWORD },
      });
      expect(response.status).not.toBe(200);
      expect(response.body).not.toContain('sans-htpasswd');
    });
  });

  describe('fichiers et chemins non servis', () => {
    it.each([
      '/apt/pub/.tmp-x',
      '/apt/pub/pool/.tmp-y',
      '/apt/pub/.lockmaster-target.json',
      '/.lockmaster-target.json',
    ])('%s : 404', async (path) => {
      const response = await server.https(path);
      expect(response.status).toBe(404);
      expect(response.body).not.toContain('temporaire');
    });

    it('private/ n est pas sous la racine web', async () => {
      expect((await server.https('/private/public-repos/pub')).status).toBe(404);
      expect((await server.https('/apt/pub/%2e%2e/%2e%2e/private/htpasswd/priv.htpasswd')).status).not.toBe(200);
    });

    it('refuse un lien symbolique vers un fichier d un autre propriétaire', async () => {
      const response = await server.https('/apt/pub/leak-file');
      expect([403, 404]).toContain(response.status);
      expect(response.body).not.toContain('root:');
    });

    it('refuse un lien symbolique de dossier vers un autre propriétaire', async () => {
      const response = await server.https('/apt/pub/leak-dir/passwd');
      expect([403, 404]).toContain(response.status);
      expect(response.body).not.toContain('root:');
    });

    it('ne liste aucun dossier', async () => {
      expect((await server.https('/apt/pub/pool/')).status).not.toBe(200);
    });

    it('lecture seule : POST refusé (405)', async () => {
      expect((await server.https('/apt/pub/pool/main/h/hello/hello.deb', { method: 'POST' })).status).toBe(405);
    });

    it('tout le reste est en 404', async () => {
      expect((await server.https('/')).status).toBe(404);
      expect((await server.https('/inconnu')).status).toBe(404);
    });
  });

  it('redirige HTTP vers HTTPS (301)', async () => {
    const response = await server.http('/apt/pub/dists/stable/InRelease');
    expect(response.status).toBe(301);
    expect(response.headers['location']).toMatch(/^https:\/\/.*\/apt\/pub\/dists\/stable\/InRelease$/);
  });
});

describe('nginx -t', () => {
  it(
    'accepte la configuration du conteneur',
    async () => {
      await expect(checkNginxConfiguration(join(DEPLOY, 'lockmaster-repo.container.conf'))).resolves.toContain(
        'test is successful',
      );
    },
    SETUP_TIMEOUT,
  );

  it(
    'accepte la configuration de référence du paquet',
    async () => {
      await expect(checkNginxConfiguration(join(DEPLOY, 'lockmaster-repo.conf'))).resolves.toContain(
        'test is successful',
      );
    },
    SETUP_TIMEOUT,
  );
});
