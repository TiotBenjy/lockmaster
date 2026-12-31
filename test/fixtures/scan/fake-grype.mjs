import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

// Faux binaire Grype : joue le scénario JSON passé en premier argument, et note chaque appel (arguments,
// environnement, répertoire courant, SBOM lu) dans le fichier `record`. Lancé par test/helpers/fake-grype.ts.
// `db update` réussi écrit dans GRYPE_DB_CACHE_DIR l'état de la base installée (`installs`), que `db status`
// rend ensuite pour ce dossier : chaque génération de base garde ainsi son propre état.

const [scenarioPath, ...args] = process.argv.slice(2);
const scenario = JSON.parse(readFileSync(scenarioPath, 'utf8'));

const sbomPath = args[0]?.startsWith('sbom:') ? args[0].slice('sbom:'.length) : undefined;
const call = {
  args,
  env: process.env,
  cwd: process.cwd(),
  cwdEntries: readdirSync(process.cwd()),
  sbom: sbomPath === undefined ? null : JSON.parse(readFileSync(sbomPath, 'utf8')),
  sbomMode: sbomPath === undefined ? null : statSync(sbomPath).mode & 0o777,
};
appendFileSync(scenario.record, `${JSON.stringify(call)}\n`);

function commandName() {
  if (sbomPath !== undefined) return 'scan';
  if (args[1] === 'update') return 'update';
  return args[1] === 'search' ? 'search' : 'status';
}

const installedStatus = join(process.env.GRYPE_DB_CACHE_DIR ?? '', 'status.json');
const command = commandName();
const reply = scenario[command] ?? {};
if (reply.writesTemp) writeFileSync(join(process.env.TMPDIR, 'vulnerability-db.tar.zst'), 'x'.repeat(reply.writesTemp));
if (command === 'status' && scenario.status === undefined && existsSync(installedStatus)) {
  process.stdout.write(readFileSync(installedStatus, 'utf8'));
} else if (reply.hang) {
  process.on('SIGTERM', () => undefined);
  setInterval(() => undefined, 1000);
} else {
  process.exitCode = reply.exitCode ?? 0;
  process.stderr.write(reply.stderr ?? '');
  const stdout = reply.stdout ?? '';
  const padding = reply.padToBytes ? ' '.repeat(reply.padToBytes - Buffer.byteLength(stdout)) : '';
  process.stdout.write(reply.floodBytes ? 'x'.repeat(reply.floodBytes) : stdout + padding);
  if (command === 'update' && process.exitCode === 0 && reply.installs !== undefined) {
    mkdirSync(join(process.env.GRYPE_DB_CACHE_DIR, '6'), { recursive: true });
    writeFileSync(installedStatus, reply.installs);
  }
}
