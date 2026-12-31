import { type ExecFileException, execFile } from 'node:child_process';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import { LockmasterError } from '#domain/errors.js';
import type { CycloneDxBom } from './sbom.types.js';
import type { GrypeCommand, GrypeOptions, GrypeRunner } from './types.js';

// Processus Grype (invariant 3, SEC-15, docs/02 §3.7) : chemin absolu, tableau d'arguments, aucun shell,
// environnement reconstruit, sorties bornées, échéance et annulation par SIGKILL. Chaque appel a son dossier
// temporaire ; le répertoire courant, HOME et les dossiers XDG désignent un sous-dossier vide, car un
// `.grype.yaml` trouvé là pourrait masquer des vulnérabilités (règle `ignore:`).

/**
 * Sortie la plus grosse relevée : environ 63 Mo (linux-libc-dev, docs/04 §2.4) ; le double laisse de la
 * marge. Mémoire : stdout et stderr en tampon puis l'arbre de JSON.parse, une analyse Grype à la fois.
 */
export const DEFAULT_MAX_OUTPUT_BYTES = 128 * 1024 * 1024;
/** Proxy sans écoute (port discard, boucle locale) : tout appel réseau de Grype échoue (SEC-15). */
const DEAD_PROXY = 'http://127.0.0.1:9';
const MAX_CAUSE_LENGTH = 2048;
/**
 * Adresse par défaut des bases dans Grype 0.120.1 (lue dans `grype config` du binaire épinglé). Contactée par
 * `db update` seulement, dans le job feeds.refresh ; l'analyse a la mise à jour automatique coupée.
 */
export const DEFAULT_DB_UPDATE_URL = 'https://grype.anchore.io/databases';
/** Dossier des fichiers temporaires de `db update`, dans la génération téléchargée. */
const DOWNLOAD_TEMP_DIR = '.download';
/** Nom qu'aucune base ne contient : seule compte la présence de la distribution. */
const COVERAGE_PROBE_PACKAGE = 'lockmaster-coverage-probe';

const aborted = () => new LockmasterError('GRYPE_ABORTED', 'analyse annulée');

export function createGrypeRunner(options: GrypeOptions): GrypeRunner {
  const paths: Array<readonly [string, string]> = [
    ['binary', options.binary],
    ['db_dir', options.dbDir],
    ['dossier de travail', options.workDir],
  ];
  if (options.dbCaCert !== undefined) paths.push(['db_ca_cert', options.dbCaCert]);
  for (const [label, path] of paths) {
    if (!isAbsolute(path))
      throw new LockmasterError('GRYPE_CONFIG_INVALID', `Grype : chemin absolu attendu (${label})`);
  }
  const dbUpdateUrl = options.dbUpdateUrl ?? DEFAULT_DB_UPDATE_URL;
  if (!isHttpsUrl(dbUpdateUrl)) {
    throw new LockmasterError('GRYPE_CONFIG_INVALID', 'Grype : adresse https attendue (db_update_url)');
  }
  return {
    async run(command, deadline, signal) {
      if (signal?.aborted) throw aborted();
      const callDir = join(options.workDir, Buffer.from(options.random.bytes(16)).toString('hex'));
      const isolatedDir = join(callDir, 'empty');
      const tempDir = temporaryDirFor(command, callDir);
      await mkdir(options.workDir, { recursive: true, mode: 0o750 });
      await mkdir(callDir, { mode: 0o700 });
      try {
        await mkdir(isolatedDir, { mode: 0o700 });
        await mkdir(tempDir, { mode: 0o700 });
        const args = await commandArguments(command, callDir);
        const env = environmentFor(command, { options, dbUpdateUrl, isolatedDir, tempDir });
        return await execute(options, args, { cwd: isolatedDir, env, deadline, signal });
      } finally {
        await rm(tempDir, { recursive: true, force: true });
        await rm(callDir, { recursive: true, force: true });
      }
    },
  };
}

async function commandArguments(command: GrypeCommand, callDir: string): Promise<string[]> {
  switch (command.kind) {
    case 'scan':
      return [`sbom:${await writeSbom(command.sbom, callDir)}`, '-o', 'json', '--by-cve'];
    case 'db-status':
      return ['db', 'status', '-o', 'json'];
    case 'distro-coverage':
      return ['db', 'search', '--distro', command.distroId, '--pkg', COVERAGE_PROBE_PACKAGE, '-o', 'json'];
    case 'db-update':
      return ['db', 'update'];
  }
}

/**
 * Fichiers temporaires de Grype. Ceux de `db update` (archive de plusieurs centaines de Mio) vont dans la
 * génération téléchargée : après un arrêt brutal de l'application, ils partent avec elle au nettoyage des
 * générations, au lieu de rester dans `data/tmp`.
 */
function temporaryDirFor(command: GrypeCommand, callDir: string): string {
  if (command.kind === 'db-update') return join(command.cacheDir, DOWNLOAD_TEMP_DIR);
  return join(callDir, 'tmp');
}

function isHttpsUrl(value: string): boolean {
  try {
    return new URL(value).protocol === 'https:';
  } catch {
    return false;
  }
}

async function writeSbom(sbom: CycloneDxBom, callDir: string): Promise<string> {
  const path = join(callDir, 'sbom.json');
  await writeFile(path, JSON.stringify(sbom), { flag: 'wx', mode: 0o600 });
  return path;
}

interface EnvironmentContext {
  readonly options: GrypeOptions;
  readonly dbUpdateUrl: string;
  readonly isolatedDir: string;
  readonly tempDir: string;
}

/**
 * Environnement complet du processus : rien n'est hérité de l'application, proxy compris. Seule `db update`
 * garde le réseau, vers l'adresse épinglée ; toute autre commande passe par un proxy sans écoute.
 */
function environmentFor(command: GrypeCommand, context: EnvironmentContext): Record<string, string> {
  if (command.kind === 'db-update') {
    return {
      ...commonEnvironment(context),
      GRYPE_DB_CACHE_DIR: command.cacheDir,
      // Le téléchargement est borné par l'échéance de la commande, pas par le délai par défaut de Grype (5 min).
      GRYPE_DB_UPDATE_DOWNLOAD_TIMEOUT: `${Math.ceil(context.options.timeoutMs / 1000)}s`,
      ...caCertificate(context.options),
    };
  }
  const cacheDir = command.kind === 'db-status' ? command.cacheDir : undefined;
  return {
    ...commonEnvironment(context),
    // Sinon Grype écarte toutes les CVE du noyau pour les paquets d'en-têtes (linux-libc-dev) : liste vide.
    GRYPE_MATCH_UPSTREAM_KERNEL_HEADERS: 'true',
    GRYPE_DB_CACHE_DIR: cacheDir ?? context.options.dbDir,
    GRYPE_DB_AUTO_UPDATE: 'false',
    // Défense en profondeur : une version future qui ajouterait un appel réseau échouerait au lieu de sortir.
    HTTP_PROXY: DEAD_PROXY,
    HTTPS_PROXY: DEAD_PROXY,
    ALL_PROXY: DEAD_PROXY,
    NO_PROXY: '',
  };
}

/** Sans certificat configuré, Grype (Go) lit le magasin du système. */
function caCertificate(options: GrypeOptions): Record<string, string> {
  if (options.dbCaCert === undefined) return {};
  return { GRYPE_DB_CA_CERT: options.dbCaCert };
}

function commonEnvironment({ options, dbUpdateUrl, isolatedDir, tempDir }: EnvironmentContext): Record<string, string> {
  return {
    HOME: isolatedDir,
    XDG_CONFIG_HOME: isolatedDir,
    // Sans elle, Grype lirait aussi /etc/xdg/grype/config.yaml.
    XDG_CONFIG_DIRS: isolatedDir,
    XDG_CACHE_HOME: isolatedDir,
    XDG_DATA_HOME: isolatedDir,
    TMPDIR: tempDir,
    GRYPE_CHECK_FOR_APP_UPDATE: 'false',
    GRYPE_DB_UPDATE_URL: dbUpdateUrl,
    GRYPE_DB_VALIDATE_AGE: 'true',
    GRYPE_DB_VALIDATE_BY_HASH_ON_START: 'true',
    GRYPE_DB_MAX_ALLOWED_BUILT_AGE: `${Math.floor(options.maxDbAgeMs / 1000)}s`,
  };
}

interface Execution {
  readonly cwd: string;
  readonly env: Record<string, string>;
  readonly deadline: number;
  readonly signal: AbortSignal | undefined;
}

function execute(options: GrypeOptions, args: readonly string[], execution: Execution): Promise<string> {
  const { cwd, env, deadline, signal } = execution;
  const processOptions = {
    cwd,
    env,
    shell: false,
    encoding: 'utf8',
    // 0 voudrait dire « sans délai » : une échéance déjà passée laisse 1 ms.
    timeout: Math.max(1, Math.ceil(deadline - performance.now())),
    killSignal: 'SIGKILL',
    maxBuffer: options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES,
    ...(signal && { signal }),
  } as const;
  return new Promise((resolve, reject) => {
    execFile(options.binary, args, processOptions, (error, stdout, stderr) => {
      if (error === null) resolve(stdout);
      else reject(processFailure(error, stderr, signal));
    });
  });
}

/** Traduit un échec du processus ; le message reste générique, la sortie d'erreur n'est qu'en cause. */
function processFailure(error: ExecFileException, stderr: string, signal: AbortSignal | undefined): LockmasterError {
  if (signal?.aborted) return aborted();
  if (error.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
    return new LockmasterError('GRYPE_OUTPUT_TOO_LARGE', 'sortie de Grype trop grande');
  }
  if (error.killed) return new LockmasterError('GRYPE_TIMEOUT', 'Grype ne termine pas dans le délai');
  // Un code texte (ENOENT, EACCES) vient du lancement ; un code de retour est un nombre.
  if (typeof error.code === 'string') {
    return new LockmasterError('GRYPE_UNAVAILABLE', `Grype ne peut pas être lancé (${error.code})`);
  }
  const { code, message } = exitReason(stderr, error);
  return new LockmasterError(code, message, { cause: new Error(readableExcerpt(stderr)) });
}

/**
 * Précise la cause d'une sortie en échec d'après le texte de Grype 0.120.1. Un texte qui changerait de
 * version ne fait que rendre le code plus général : l'analyse échoue de toute façon.
 */
function exitReason(stderr: string, error: ExecFileException): { code: string; message: string } {
  if (stderr.includes('OS not present')) {
    return { code: 'GRYPE_DISTRO_UNKNOWN', message: 'la base de vulnérabilités ne couvre pas cette distribution' };
  }
  if (stderr.includes('database does not exist')) {
    return { code: 'GRYPE_DB_MISSING', message: 'base de vulnérabilités absente' };
  }
  if (stderr.includes('max allowed age is')) {
    return { code: 'GRYPE_DB_STALE', message: 'base de vulnérabilités trop vieille' };
  }
  if (stderr.includes('failed to load vulnerability db') || stderr.includes('bad db checksum')) {
    return { code: 'GRYPE_DB_INVALID', message: 'base de vulnérabilités illisible ou altérée' };
  }
  return { code: 'GRYPE_FAILED', message: `Grype a échoué (${error.code ?? error.signal ?? 'raison inconnue'})` };
}

/** Extrait borné, sans caractère de contrôle : il peut finir dans un journal. */
function readableExcerpt(stderr: string): string {
  return stderr.slice(0, MAX_CAUSE_LENGTH).replace(/\p{C}/gu, ' ');
}
