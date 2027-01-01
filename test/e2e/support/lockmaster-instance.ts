import { appendFileSync, chmodSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { type RunningServer, startServer } from '#cli/commands/serve.js';
import { loadConfig } from '#config/load.js';
import { type Db, databasePath, openDatabase } from '#db/connection.js';
import { findPackageById } from '#db/repos/packages.js';
import type { PackageRecord, PackageState } from '#db/repos/packages.types.js';
import type { ReviewItem } from '#pipeline/review.types.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { readyForInit } from '#test/helpers/init.js';
import { createDebRepository, createToken, grantRole, waitFor } from '#test/helpers/upload-install.js';
import { startClamd } from './clamd-server.js';
import { assertGrypeDatabaseYoungerThan, GRYPE_BINARY, GRYPE_DB_DIR } from './grype-dev.js';
import type {
  AuditRow,
  DecisionRow,
  Installation,
  LockmasterInstance,
  ScanRunRow,
  UploadResponse,
} from './lockmaster-instance.types.js';

// Installation Lockmaster complète des tests e2e : `lockmaster init`, dépôt deb créé par la CLI, deux comptes
// maintainer (`ci` qui dépose, `relecteur` qui relit) et leurs jetons créés par la CLI, et `serve` avec les
// vrais analyseurs : clamd (base de test, clamd-server.ts) et Grype avec la base officielle préparée dans
// out/grype (grype-dev.ts). Aucun raccourci : chaque paquet passe par le pipeline de sécurité complet.

const MIB = 1024 * 1024;
/** Plafond de `scanners.grype.max_db_age` : la base préparée à la main sert ainsi le plus longtemps possible. */
const MAX_DB_AGE_DAYS = 90;
const SETUP_TIMEOUT_MS = 120_000;
/** Analyse complète d'un paquet (clamd puis Grype sur la vraie base, une analyse à la fois). */
const DECISION_TIMEOUT_MS = 300_000;
const IN_PIPELINE: ReadonlySet<PackageState> = new Set(['received', 'validating', 'scanning']);

function withDatabase<T>(dataDir: string, read: (db: Db) => T): T {
  const db = openDatabase(databasePath(dataDir), { create: false });
  try {
    return read(db);
  } finally {
    db.close();
  }
}

/** Base Grype installée comme par grype.db_update : `db_dir/current` désigne la base préparée. */
function linkGrypeDatabase(root: string): string {
  const dbDir = join(root, 'vulndb');
  mkdirSync(dbDir, { mode: 0o750 });
  symlinkSync(GRYPE_DB_DIR, join(dbDir, 'current'));
  return dbDir;
}

/** Sonde des limites de clamd bornée à 2 Mio, comme test/e2e/scan/pipeline-clamd.test.ts ; Grype hors ligne. */
function scannersConfig(clamdAddress: string, grypeDbDir: string): string {
  return `
[scanners.clamav]
address = "${clamdAddress}"
max_stream_bytes = ${2 * MIB}

[scanners.grype]
binary = "${GRYPE_BINARY}"
db_dir = "${grypeDbDir}"
max_db_age = "${MAX_DB_AGE_DAYS}d"
auto_update = false
`;
}

async function waitUntilReady(port: number): Promise<void> {
  const deadline = Date.now() + SETUP_TIMEOUT_MS;
  for (;;) {
    const response = await fetch(`http://127.0.0.1:${port}/readyz`);
    if (response.status === 200) return;
    if (Date.now() > deadline) throw new Error(`serve non prêt (sonde de clamd) : ${await response.text()}`);
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
}

type InstanceFields = Pick<
  LockmasterInstance,
  'install' | 'repo' | 'publicKey' | 'targetRoot' | 'uploaderToken' | 'reviewerToken'
>;

/** Arrêt des services démarrés avant l'installation : signataire de test et clamd. */
type StopServices = () => Promise<void>;

class LockmasterTestInstance implements LockmasterInstance {
  readonly install: Installation;
  readonly repo: string;
  readonly publicKey: string;
  readonly targetRoot: string;
  readonly uploaderToken: string;
  readonly reviewerToken: string;
  readonly #stopServices: StopServices;
  #running: RunningServer | undefined;

  constructor(fields: InstanceFields, stopServices: StopServices) {
    this.install = fields.install;
    this.repo = fields.repo;
    this.publicKey = fields.publicKey;
    this.targetRoot = fields.targetRoot;
    this.uploaderToken = fields.uploaderToken;
    this.reviewerToken = fields.reviewerToken;
    this.#stopServices = stopServices;
  }

  serveTargetThrough(url: string): void {
    const text = readFileSync(this.install.config, 'utf8');
    writeFileSync(
      this.install.config,
      text.replace('public_url = "http://127.0.0.1:1"', `public_url = "${url}"\nverify = false`),
    );
  }

  async startServe(): Promise<void> {
    this.#running = await startServer(this.#config());
    await waitUntilReady(this.#config().http.listen.port);
  }

  async stopServe(): Promise<void> {
    await this.#running?.stop();
    this.#running = undefined;
  }

  async upload(bytes: Uint8Array): Promise<UploadResponse> {
    const response = await fetch(this.#api(`/repos/${this.repo}/packages`), {
      method: 'PUT',
      headers: { authorization: `Bearer ${this.uploaderToken}`, 'content-type': 'application/octet-stream' },
      body: Buffer.from(bytes),
    });
    const text = await response.text();
    if (response.status !== 202) throw new Error(`upload : ${response.status} ${text}`);
    return JSON.parse(text) as UploadResponse;
  }

  async waitForDecision(packageId: string): Promise<PackageState> {
    let state: PackageState | undefined;
    await waitFor(() => {
      state = this.packageRecord(packageId)?.state;
      return state !== undefined && !IN_PIPELINE.has(state);
    }, DECISION_TIMEOUT_MS);
    if (state === undefined || state === 'error') {
      throw new Error(`pipeline en échec (${state}) : ${JSON.stringify(this.scanRunsOf(packageId))}`);
    }
    return state;
  }

  decide(token: string, packageId: string, verdict: 'allow' | 'block', reason: string): Promise<Response> {
    return fetch(this.#api(`/packages/${packageId}/decisions`), {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ verdict, reason }),
    });
  }

  async reviewQueue(token: string): Promise<ReviewItem[]> {
    const response = await fetch(this.#api('/review'), { headers: { authorization: `Bearer ${token}` } });
    const text = await response.text();
    if (response.status !== 200) throw new Error(`file de revue : ${response.status} ${text}`);
    return (JSON.parse(text) as { items: ReviewItem[] }).items;
  }

  packageRecord(packageId: string): PackageRecord | undefined {
    return this.#read((db) => findPackageById(db, packageId));
  }

  auditOf(packageId: string): AuditRow[] {
    const sql = 'SELECT actor, action, details FROM audit_event WHERE target = ? ORDER BY seq';
    const rows = this.#read((db) => db.prepare(sql).all(packageId)) as Array<
      Omit<AuditRow, 'details'> & { details: string }
    >;
    return rows.map((row) => ({ ...row, details: JSON.parse(row.details) as Record<string, unknown> }));
  }

  decisionsOf(packageId: string): DecisionRow[] {
    const sql = 'SELECT verdict, source, actor, reason, rule_id FROM decision WHERE package_id = ? ORDER BY created_at';
    return this.#read((db) => db.prepare(sql).all(packageId)) as DecisionRow[];
  }

  scanRunsOf(packageId: string): ScanRunRow[] {
    const sql = 'SELECT scanner, status, summary FROM scan_run WHERE package_id = ? ORDER BY started_at';
    return this.#read((db) => db.prepare(sql).all(packageId)) as ScanRunRow[];
  }

  async close(): Promise<void> {
    await this.stopServe();
    await this.#stopServices();
  }

  #config() {
    return loadConfig({ path: this.install.config, env: {} });
  }

  #api(path: string): string {
    return `http://127.0.0.1:${this.#config().http.listen.port}/api/v1${path}`;
  }

  #read<T>(query: (db: Db) => T): T {
    return withDatabase(this.install.dataDir, query);
  }
}

/** Dépôt, comptes et jetons créés par la CLI sur une installation déjà configurée. */
async function prepareInstallation(install: Installation, initArgs: string[], repo: string): Promise<InstanceFields> {
  const targetRoot = join(install.root, 'repo');
  // Racine lisible par nginx (cible locale servie par le conteneur repo des e2e de publication).
  mkdirSync(targetRoot, { mode: 0o755 });
  chmodSync(install.root, 0o755);
  const init = await cli(initArgs);
  if (init.code !== 0) throw new Error(`init : ${init.stderr}`);
  const { publicKey } = await createDebRepository(install.config, repo);
  grantRole(install.dataDir, 'ci', 'maintainer');
  grantRole(install.dataDir, 'relecteur', 'maintainer');
  const uploaderToken = await createToken(install.config, 'ci', [`pkg:upload:${repo}`, `review:decide:${repo}`]);
  const reviewerToken = await createToken(install.config, 'relecteur', [`review:decide:${repo}`]);
  return { install, repo, publicKey, targetRoot, uploaderToken, reviewerToken };
}

/** Installation prête, `serve` arrêté : l'appelant peut encore modifier la configuration avant startServe. */
export async function startLockmasterInstance(repo: string): Promise<LockmasterInstance> {
  const install = installation(await freePort());
  const ready = await readyForInit(install);
  const stopped: Array<() => Promise<void>> = [async () => install.cleanup(), () => ready.stop()];
  const stopServices = async () => {
    for (const stop of stopped.splice(0).reverse()) await stop();
  };
  try {
    const clamd = await startClamd();
    stopped.push(() => clamd.stop());
    mkdirSync(join(install.root, 'tmp'));
    await assertGrypeDatabaseYoungerThan(MAX_DB_AGE_DAYS, join(install.root, 'tmp'));
    appendFileSync(install.config, scannersConfig(clamd.unixAddress, linkGrypeDatabase(install.root)));
    const fields = await prepareInstallation(install, ready.initArgs, repo);
    return new LockmasterTestInstance(fields, stopServices);
  } catch (error) {
    await stopServices();
    throw error;
  }
}
