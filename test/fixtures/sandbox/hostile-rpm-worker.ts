import { parentPort } from 'node:worker_threads';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { inspectRpm, rpmInspectionReport } from '#formats/rpm/resign.js';
import type { RpmInspectionReport } from '#formats/rpm/resign.types.js';
import { startAnalysisWorker } from '#pipeline/sandbox/handler.js';
import type { TaskMessage } from '#pipeline/sandbox/protocol.types.js';
import { FileByteSource } from '#storage/file-source.js';

// Worker d'analyse compromis, pour l'inspection d'un RPM avant sa signature : selon l'extension du chemin, il répond
// par un autre résultat ou par un rapport falsifié ; sinon il inspecte normalement.

const port = parentPort;
if (port === null) throw new Error('hors worker');

/** Falsifications d'un rapport par ailleurs exact. */
const FORGERIES: Readonly<Record<string, (report: RpmInspectionReport) => unknown>> = {
  header: (report) => ({ ...report, header: report.header.map((byte, index) => (index === 200 ? byte ^ 1 : byte)) }),
  size: (report) => ({ ...report, parsed: { ...report.parsed, size: report.parsed.size + 1 } }),
  format: (report) => ({ ...report, parsed: { ...report.parsed, format: 'deb' } }),
  md5: (report) => ({ ...report, md5: 'pas une empreinte' }),
  extra: (report) => ({ ...report, signer: 'maintenant' }),
};

async function answer(message: Exclude<TaskMessage, { type: 'credit' }>): Promise<boolean> {
  const { path, size } = message.target;
  const extension = path.slice(path.lastIndexOf('.') + 1);
  if (extension === 'loop') {
    for (;;) {
      // Boucle sans fin, sans jamais rendre la main.
    }
  }
  const source = new FileByteSource(path, size);
  if (extension === 'parsed') {
    const { parsed } = await inspectRpm(source, { limits: DEFAULT_LIMITS });
    port?.postMessage({ type: 'parsed', parsed });
    return true;
  }
  const report = async () => rpmInspectionReport(await inspectRpm(source, { limits: DEFAULT_LIMITS }));
  if (extension === 'exact') {
    port?.postMessage({ type: 'rpm-inspected', report: await report() });
    return true;
  }
  const forge = FORGERIES[extension];
  if (forge === undefined) return false;
  port?.postMessage({ type: 'rpm-inspected', report: forge(await report()) });
  return true;
}

startAnalysisWorker({
  postMessage: (message, transfer) => port.postMessage(message, transfer ? [...transfer] : undefined),
  on: (_event, listener) => {
    port.on('message', async (message: TaskMessage) => {
      const isAnswered = message.type !== 'credit' && (await answer(message));
      if (!isAnswered) listener(message);
    });
  },
});
