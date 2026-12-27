// Client apt des tests e2e : un conteneur Debian 12 ou 13 (images épinglées) qui ne connaît que le dépôt
// de test, configuré comme le recommande docs/03 §2.5 : fichier deb822 avec `Signed-By` vers un trousseau
// binaire déposé hors bande. Les sources Debian par défaut sont retirées : le test ne dépend pas d'Internet.

import { readFile } from 'node:fs/promises';
import type { AptClient, AptClientOptions, AptCommandResult, UpdateLoopReport } from './apt-client.types.js';
import { pinnedImage, startContainer } from './containers.js';
import type { Container } from './containers.types.js';

const KEYRING_PATH = '/usr/share/keyrings/lockmaster-test.gpg';
const CA_PATH = '/etc/lockmaster-test-ca.crt';
const SOURCES_PATH = '/etc/apt/sources.list.d/lockmaster-test.sources';
const TLS_CONFIG_PATH = '/etc/apt/apt.conf.d/50lockmaster-test-tls';
const OUTPUT_PATH = '/var/tmp/lockmaster-apt.out';
const OUTPUT_TAIL_BYTES = 8192;
const LOOP_SCRIPT_PATH = '/usr/local/bin/lockmaster-update-loop.sh';
const LOOP_STOP_TIMEOUT_MS = 120_000;
const PACKAGE_NAME = /^[a-z0-9][a-z0-9+.-]*$/;

const APT_ENVIRONMENT = 'DEBIAN_FRONTEND=noninteractive';
// Pas de nouvelle tentative : une erreur transitoire doit se voir, pas se masquer.
const APT_OPTIONS = '-o Acquire::Retries=0';

/**
 * Boucle d'`apt-get update` (le journal est créé vide par startUpdateLoop avant le lancement) : un tour = une ligne `ok` ou `fail` dans le journal ; la fin des trois
 * premiers échecs est gardée pour le diagnostic. `loop.stop` demande l'arrêt, `loop.done` le confirme.
 */
const UPDATE_LOOP_SCRIPT = `#!/bin/sh
set -u
export ${APT_ENVIRONMENT}
dir=/var/tmp
failures=0
while [ ! -e "$dir/loop.stop" ]; do
  if apt-get update ${APT_OPTIONS} > "$dir/loop.last" 2>&1; then
    echo ok >> "$dir/loop.log"
  else
    failures=$((failures + 1))
    echo fail >> "$dir/loop.log"
    if [ "$failures" -le 3 ]; then tail -c 4096 "$dir/loop.last" > "$dir/loop.fail.$failures"; fi
  fi
  sleep 0.1
done
touch "$dir/loop.done"
`;

function sourcesFile(options: AptClientOptions): string {
  const components = (options.components ?? ['main']).join(' ');
  return [
    'Types: deb',
    `URIs: ${options.repositoryUrl}`,
    `Suites: ${options.suite}`,
    `Components: ${components}`,
    `Signed-By: ${KEYRING_PATH}`,
    '',
  ].join('\n');
}

/** Un nombre écrit par nos propres commandes sh ; autre chose est une erreur du test, pas une donnée à interpréter. */
function parseCounter(text: string): number {
  const trimmed = text.trim();
  if (!/^\d+$/.test(trimmed)) throw new Error(`compteur illisible : ${trimmed.slice(0, 50)}`);
  return Number(trimmed);
}

async function runCommand(container: Container, command: string): Promise<AptCommandResult> {
  const exitText = await container.sh(`${APT_ENVIRONMENT} ${command} > ${OUTPUT_PATH} 2>&1; echo $?`);
  const output = await container.sh(`tail -c ${OUTPUT_TAIL_BYTES} ${OUTPUT_PATH}`);
  return { exitCode: parseCounter(exitText), output };
}

async function prepareContainer(container: Container, options: AptClientOptions): Promise<void> {
  await container.sh('rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*');
  await container.sh(`cat > ${KEYRING_PATH}`, options.keyring);
  await container.sh(`cat > ${CA_PATH}`, await readFile(options.caPath));
  await container.sh(`cat > ${TLS_CONFIG_PATH}`, `Acquire::https::CaInfo "${CA_PATH}";\n`);
  await container.sh(`cat > ${SOURCES_PATH}`, sourcesFile(options));
  await container.sh(`cat > ${LOOP_SCRIPT_PATH} && chmod 0755 ${LOOP_SCRIPT_PATH}`, UPDATE_LOOP_SCRIPT);
}

async function waitForLoopEnd(container: Container): Promise<void> {
  const deadline = Date.now() + LOOP_STOP_TIMEOUT_MS;
  while (Date.now() < deadline) {
    const done = await container.sh('test -e /var/tmp/loop.done && echo yes || echo no');
    if (done.trim() === 'yes') return;
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw new Error("la boucle apt update ne s'est pas arrêtée");
}

async function readLoopReport(container: Container): Promise<UpdateLoopReport> {
  const runs = parseCounter(await container.sh('grep -c . /var/tmp/loop.log || true'));
  const failures = parseCounter(await container.sh('grep -c "^fail$" /var/tmp/loop.log || true'));
  const failureOutputs: string[] = [];
  for (let index = 1; index <= Math.min(failures, 3); index += 1) {
    failureOutputs.push(await container.sh(`cat /var/tmp/loop.fail.${index}`));
  }
  return { runs, failures, failureOutputs };
}

export async function startAptClient(options: AptClientOptions): Promise<AptClient> {
  const container = await startContainer(pinnedImage(options.distribution), { network: options.network });
  try {
    await prepareContainer(container, options);
  } catch (error) {
    await container.stop();
    throw error;
  }

  return {
    update: () => runCommand(container, `apt-get update ${APT_OPTIONS}`),
    install: (packageName) => {
      if (!PACKAGE_NAME.test(packageName)) throw new Error(`nom de paquet refusé : ${packageName}`);
      return runCommand(container, `apt-get install -y --no-install-recommends ${APT_OPTIONS} ${packageName}`);
    },
    installedVersion: async (packageName) => {
      if (!PACKAGE_NAME.test(packageName)) throw new Error(`nom de paquet refusé : ${packageName}`);
      const version = await container.sh(
        `dpkg-query -W -f='\${db:Status-Abbrev} \${Version}' ${packageName} 2>/dev/null || true`,
      );
      const installed = /^ii\s+(\S+)$/.exec(version.trim());
      return installed?.[1];
    },
    sh: (script) => container.sh(script),
    startUpdateLoop: async () => {
      await container.sh('rm -f /var/tmp/loop.* && : > /var/tmp/loop.log');
      await container.shDetached(LOOP_SCRIPT_PATH);
    },
    stopUpdateLoop: async () => {
      await container.sh('touch /var/tmp/loop.stop');
      await waitForLoopEnd(container);
      return readLoopReport(container);
    },
    stop: () => container.stop(),
  };
}
