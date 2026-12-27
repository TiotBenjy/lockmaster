// Serveur de dépôt des tests e2e : le conteneur nginx `repo` de deploy/compose.yaml (image épinglée,
// configuration lockmaster-repo.container.conf, racine en lecture seule, utilisateur 101, aucune
// capacité), sur un réseau dédié que les conteneurs clients rejoignent par le nom du conteneur.

import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmod, copyFile, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { createNetwork, engine, engineRun, pinnedImage, removeNetwork } from './containers.js';
import { httpRequestRaw } from './http-request.js';
import type { HttpRequestOptions } from './http-request.types.js';
import type { RepoServer, RepoServerOptions } from './repo-server.types.js';

const ROOT = join(import.meta.dirname, '../../..');
const CONTAINER_CONF = join(ROOT, 'deploy/nginx/lockmaster-repo.container.conf');
const GEN_TEST_CERT = join(ROOT, 'deploy/gen-test-cert.sh');
const HTTPS_CONTAINER_PORT = 8443;
const HTTP_CONTAINER_PORT = 8080;
const READY_TIMEOUT_MS = 30_000;
const NGINX_UID = '101';

const execFileAsync = promisify(execFile);

/**
 * Montage lisible par nginx (UID 101) quel que soit le moteur : Podman rootless projette l'utilisateur
 * de l'hôte sur l'UID 101 (`keep-id`), Docker lance nginx en 101 et lit les fichiers par leurs droits "autres".
 * Les liens symboliques sont ainsi jugés comme sur un hôte réel (`disable_symlinks if_not_owner`) :
 * un lien et sa cible du même propriétaire passent, une cible de root est refusée.
 */
function userArguments(): string[] {
  if (engine === 'podman') return [`--userns=keep-id:uid=${NGINX_UID},gid=${NGINX_UID}`];
  return ['--user', `${NGINX_UID}:${NGINX_UID}`];
}

/** Durcissement identique au service `repo` de deploy/compose.yaml. */
const HARDENING_ARGUMENTS = [
  '--read-only',
  '--tmpfs',
  '/tmp',
  '--tmpfs',
  '/var/cache/nginx',
  '--cap-drop=ALL',
  '--security-opt',
  'no-new-privileges:true',
];

/** Certificat auto-signé (SAN : le nom d'hôte donné, localhost, 127.0.0.1) par le script du dépôt. */
async function createTestCertificate(certificateDirectory: string, hostname: string): Promise<void> {
  await execFileAsync('sh', [GEN_TEST_CERT, certificateDirectory, hostname]);
}

/**
 * Copie de la configuration dans le dossier de travail : le montage `z` (SELinux) ne doit pas
 * rétiqueter les fichiers du dépôt de code.
 */
async function copyConfiguration(configurationPath: string, workDirectory: string): Promise<string> {
  const copy = join(workDirectory, 'nginx.conf');
  await copyFile(configurationPath, copy);
  await chmod(copy, 0o644);
  return copy;
}

/** Dossier temporaire traversable par l'UID 101 (mkdtemp crée en 0700). */
async function createWorkDirectory(): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), 'lockmaster-e2e-repo-'));
  await chmod(directory, 0o755);
  return directory;
}

async function publishedPort(container: string, containerPort: number): Promise<number> {
  const output = await engineRun(['port', container, `${containerPort}/tcp`]);
  const firstLine = output.split('\n')[0] ?? '';
  const match = /:(\d+)$/.exec(firstLine.trim());
  if (match?.[1] === undefined) throw new Error(`port ${containerPort} non publié : ${output.slice(0, 200)}`);
  return Number(match[1]);
}

async function waitUntilServing(httpsPort: number, ca: string, readLogs: () => Promise<string>): Promise<void> {
  const deadline = Date.now() + READY_TIMEOUT_MS;
  let lastError = '';
  while (Date.now() < deadline) {
    try {
      await httpRequestRaw('127.0.0.1', httpsPort, 'https', '/', { ca });
      return;
    } catch (error) {
      lastError = (error as Error).message;
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }
  throw new Error(`nginx ne répond pas après ${READY_TIMEOUT_MS} ms (${lastError})\n${await readLogs()}`);
}

export async function startRepoServer(options: RepoServerOptions): Promise<RepoServer> {
  const suffix = randomBytes(4).toString('hex');
  const containerName = `lockmaster-e2e-repo-${suffix}`;
  const workDirectory = await createWorkDirectory();
  const certificateDirectory = join(workDirectory, 'tls');
  const caPath = join(certificateDirectory, 'repo.crt');
  let network: string | undefined;
  let started = false;

  const readLogs = async (): Promise<string> => {
    try {
      return await engineRun(['logs', containerName]);
    } catch {
      return '(journal indisponible)';
    }
  };
  const stop = async (): Promise<void> => {
    if (started) await engineRun(['rm', '-f', '-t', '0', containerName]);
    started = false;
    if (network !== undefined) await removeNetwork(network);
    network = undefined;
    await rm(workDirectory, { recursive: true, force: true });
  };

  try {
    await createTestCertificate(certificateDirectory, containerName);
    const configurationCopy = await copyConfiguration(CONTAINER_CONF, workDirectory);
    network = await createNetwork();
    await engineRun([
      'run',
      '-d',
      '--rm',
      '--name',
      containerName,
      '--network',
      network,
      ...userArguments(),
      ...HARDENING_ARGUMENTS,
      '-p',
      `127.0.0.1::${HTTPS_CONTAINER_PORT}`,
      '-p',
      `127.0.0.1::${HTTP_CONTAINER_PORT}`,
      '-v',
      `${options.root}:/srv/lockmaster-repo:ro,z`,
      '-v',
      `${configurationCopy}:/etc/nginx/conf.d/default.conf:ro,z`,
      '-v',
      `${certificateDirectory}:/etc/nginx/tls:ro,z`,
      pinnedImage('NGINX_UNPRIVILEGED'),
    ]);
    started = true;
    const httpsPort = await publishedPort(containerName, HTTPS_CONTAINER_PORT);
    const httpPort = await publishedPort(containerName, HTTP_CONTAINER_PORT);
    const ca = await readFile(caPath, 'utf8');
    await waitUntilServing(httpsPort, ca, readLogs);
    return {
      url: `https://${containerName}:${HTTPS_CONTAINER_PORT}`,
      network,
      caPath,
      https: (path: string, requestOptions: HttpRequestOptions = {}) =>
        httpRequestRaw('127.0.0.1', httpsPort, 'https', path, { ca, ...requestOptions }),
      http: (path: string) => httpRequestRaw('127.0.0.1', httpPort, 'http', path),
      logs: readLogs,
      stop,
    };
  } catch (error) {
    await stopQuietly(stop);
    throw error;
  }
}

/** Nettoyage après un échec de démarrage : l'erreur d'origine reste celle qui est rapportée. */
async function stopQuietly(stop: () => Promise<void>): Promise<void> {
  try {
    await stop();
  } catch {
    // ignoré : voir le commentaire de la fonction
  }
}

/**
 * `nginx -t` d'une configuration dans l'image épinglée du serveur de dépôt, avec un certificat de test.
 * Rend la sortie de nginx (qui écrit sur stderr) ; échoue si nginx refuse la configuration.
 */
export async function checkNginxConfiguration(configurationPath: string): Promise<string> {
  const workDirectory = await createWorkDirectory();
  const certificateDirectory = join(workDirectory, 'tls');
  try {
    await createTestCertificate(certificateDirectory, 'repo.example.com');
    const configurationCopy = await copyConfiguration(configurationPath, workDirectory);
    return await engineRun([
      'run',
      '--rm',
      ...userArguments(),
      '--cap-drop=ALL',
      // La configuration de référence écoute sur 80 et 443 : nginx -t essaie de s'y lier, même sans droits.
      '--sysctl',
      'net.ipv4.ip_unprivileged_port_start=0',
      // Dossier de journaux de l'hôte du paquet (access_log de la configuration de référence), inscriptible ici.
      '--tmpfs',
      '/var/log/nginx:mode=1777',
      '--entrypoint',
      'sh',
      '-v',
      `${configurationCopy}:/etc/nginx/conf.d/default.conf:ro,z`,
      '-v',
      `${certificateDirectory}:/etc/nginx/tls:ro,z`,
      pinnedImage('NGINX_UNPRIVILEGED'),
      '-c',
      // Sortie sur stdout si OK, sur stderr sinon : engineRun ne rend que stdout en cas de succès.
      'output=$(nginx -t 2>&1) && echo "$output" || { echo "$output" >&2; exit 1; }',
    ]);
  } finally {
    await rm(workDirectory, { recursive: true, force: true });
  }
}
