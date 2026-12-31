import { LockmasterError } from '#domain/errors.js';
import { describeVulnDatabaseUpdaterContract } from '#test/contracts/vuln-database-updater.contract.js';
import { FakeVulnDatabaseUpdater } from '#test/fakes/vuln-database-updater.js';

describeVulnDatabaseUpdaterContract('faux', (outcome) => {
  const updater = new FakeVulnDatabaseUpdater();
  if (outcome === 'fails') updater.failure = new LockmasterError('GRYPE_FAILED', 'panne simulée');
  return updater;
});
