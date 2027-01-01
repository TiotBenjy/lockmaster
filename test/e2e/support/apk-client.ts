// Client apk des tests e2e : un conteneur Alpine 3.20 ou 3.22 (images épinglées) qui ne connaît que le dépôt
// de test, configuré par les fichiers que rend la configuration client (docs/03 §4.4) : dépôt étiqueté, clé
// sous son nom exact. Les dépôts Alpine par défaut sont retirés : le test ne dépend pas d'Internet.

import { readFile } from 'node:fs/promises';
import type { ApkClient, ApkClientOptions, ApkCommandResult } from './apk-client.types.js';
import { pinnedImage, startContainer } from './containers.js';
import type { Container } from './containers.types.js';

const OUTPUT_PATH = '/tmp/lockmaster-apk.out';
const OUTPUT_TAIL_BYTES = 8192;
/** Arguments et chemins des tests : rien que le shell du conteneur interpréterait. */
const SAFE_WORD = /^[A-Za-z0-9@./_+=-]+$/;

function safeWord(word: string): string {
  if (!SAFE_WORD.test(word)) throw new Error(`argument refusé : ${word}`);
  return word;
}

async function run(container: Container, args: readonly string[]): Promise<ApkCommandResult> {
  const command = args.map(safeWord).join(' ');
  const exitText = (await container.sh(`apk ${command} > ${OUTPUT_PATH} 2>&1; echo $?`)).trim();
  if (!/^\d+$/.test(exitText)) throw new Error(`code de sortie illisible : ${exitText.slice(0, 50)}`);
  const output = await container.sh(`tail -c ${OUTPUT_TAIL_BYTES} ${OUTPUT_PATH}`);
  return { exitCode: Number(exitText), output };
}

async function prepareContainer(container: Container, options: ApkClientOptions): Promise<void> {
  await container.sh('cat >> /etc/ssl/certs/ca-certificates.crt', await readFile(options.caPath));
  await container.sh(': > /etc/apk/repositories && mkdir -p /etc/apk/repositories.d');
  for (const { path, mode, content } of options.files) {
    const file = safeWord(path);
    await container.sh(`cat > ${file} && chmod ${mode} ${file}`, content);
  }
}

export async function startApkClient(options: ApkClientOptions): Promise<ApkClient> {
  const container = await startContainer(pinnedImage(options.distribution), { network: options.network });
  try {
    await prepareContainer(container, options);
  } catch (error) {
    await container.stop();
    throw error;
  }
  return {
    apk: (...args) => run(container, args),
    readFile: async (path) => {
      const file = safeWord(path);
      const content = await container.sh(`if [ -e ${file} ]; then echo present; cat ${file}; fi`);
      if (!content.startsWith('present\n')) return undefined;
      return content.slice('present\n'.length);
    },
    writeFile: async (path, data) => {
      await container.sh(`cat > ${safeWord(path)}`, data);
    },
    stop: () => container.stop(),
  };
}
