import { generateKeyPairSync } from 'node:crypto';
import { expect, it } from 'vitest';
import { apkKeyFingerprint } from '#crypto/apk-rsa.js';
import { buildClientSetup } from '#domain/client-setup.js';
import { repositoryOf } from '#test/helpers/client-setup.js';

// apk-tools 2.14.12 garde un index de moins de 4 heures, même sur `apk update` : la commande rendue doit
// l'ignorer, sinon un correctif ou un retrait n'est pas vu (docs/03 §4.4, vérifié par test/e2e/publish).

it("rafraîchit l'index apk sans tenir compte du cache du client", () => {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const setup = buildClientSetup({
    repository: repositoryOf('apk'),
    channel: 'stable',
    key: { publicKey: pem, fingerprint: apkKeyFingerprint(pem), createdAt: Date.UTC(2027, 0, 1) },
    publicUrl: 'https://repo.example.test',
  });
  const refresh = setup.commands.filter((command) => command.purpose === 'refresh');
  expect(refresh).toEqual([{ purpose: 'refresh', command: 'apk --cache-max-age 0 update' }]);
});
