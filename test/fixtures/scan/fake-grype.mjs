import { appendFileSync, readdirSync, readFileSync, statSync } from 'node:fs';

// Faux binaire Grype : joue le scénario JSON passé en premier argument, et note chaque appel (arguments,
// environnement, répertoire courant, SBOM lu) dans le fichier `record`. Lancé par test/helpers/fake-grype.ts.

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
  return args[1] === 'search' ? 'search' : 'status';
}

const reply = scenario[commandName()] ?? {};
if (reply.hang) {
  process.on('SIGTERM', () => undefined);
  setInterval(() => undefined, 1000);
} else {
  process.exitCode = reply.exitCode ?? 0;
  process.stderr.write(reply.stderr ?? '');
  const stdout = reply.stdout ?? '';
  const padding = reply.padToBytes ? ' '.repeat(reply.padToBytes - Buffer.byteLength(stdout)) : '';
  process.stdout.write(reply.floodBytes ? 'x'.repeat(reply.floodBytes) : stdout + padding);
}
