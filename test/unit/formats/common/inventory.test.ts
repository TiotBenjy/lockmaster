import { describe, expect, it } from 'vitest';
import type { InstalledEntry } from '#domain/content-inventory.js';
import { InventoryBuilder, installedPath, isSensitivePath, MAX_LISTED_PATHS } from '#formats/common/inventory.js';

// Inventaire du contenu installé (docs/03 §2.1, règle `sensitive-content` de docs/04 §3, SEC-02).

function entry(path: string, patch: Partial<InstalledEntry> = {}): InstalledEntry {
  return { path, type: 'file', mode: 0o644, capabilities: false, ...patch };
}

function inventoryOf(...entries: InstalledEntry[]) {
  const builder = new InventoryBuilder();
  for (const item of entries) builder.add(item);
  return builder.build();
}

describe('installedPath', () => {
  it.each([
    ['./usr/bin/x', '/usr/bin/x'],
    ['usr//bin/./x', '/usr/bin/x'],
    ['./', '/'],
  ])('%s -> %s', (archive, expected) => {
    expect(installedPath(archive)).toBe(expected);
  });

  it.each(['/etc/passwd', './usr/../../etc/x', 'a\u0001b', 'a\\b'])('refuse %s', (archive) => {
    expect(() => installedPath(archive)).toThrow(expect.objectContaining({ code: 'FORMAT_INVALID' }));
  });
});

describe('isSensitivePath', () => {
  it.each([
    '/etc/cron.d/backup',
    '/etc/crontab',
    '/etc/cron.daily/x',
    '/etc/apt/apt.conf.d/99x',
    '/etc/apt/trusted.gpg.d/x.gpg',
    '/etc/apt/sources.list.d/x.list',
    '/etc/sudoers.d/x',
    '/etc/sudoers',
    '/etc/ld.so.preload',
    '/etc/ld.so.conf.d/x.conf',
    '/etc/udev/rules.d/99.rules',
    '/lib/udev/rules.d/99.rules',
    '/usr/lib/udev/rules.d/99.rules',
    '/lib/systemd/system/x.service',
    '/usr/lib/systemd/system/x.service',
    '/etc/systemd/system/x.service',
    '/etc/profile.d/x.sh',
    '/etc/yum.repos.d/x.repo',
    '/etc/pki/rpm-gpg/RPM-GPG-KEY-x',
    '/etc/apk/keys/x.rsa.pub',
    '/etc/apk/repositories',
    '/root/.ssh/authorized_keys',
    '/etc/rc.local',
    '/etc/init.d/x',
  ])('sensible : %s', (path) => {
    expect(isSensitivePath(path)).toBe(true);
  });

  it.each(['/usr/bin/hello', '/etc/hello.conf', '/usr/share/doc/x', '/etc/c', '/var/lib/x'])(
    'ordinaire : %s',
    (path) => {
      expect(isSensitivePath(path)).toBe(false);
    },
  );
});

describe('InventoryBuilder', () => {
  it('un paquet ordinaire ne relève rien', () => {
    const inventory = inventoryOf(
      entry('/usr', { type: 'directory', mode: 0o755 }),
      entry('/usr/bin/hello', { mode: 0o755 }),
      entry('/tmp', { type: 'directory', mode: 0o1777 }),
      entry('/usr/lib/libx.so', { type: 'symlink', mode: 0o777, linkTarget: 'libx.so.1' }),
    );
    expect(inventory).toEqual({
      entries: 4,
      setuid: [],
      setgid: [],
      devices: [],
      worldWritable: [],
      capabilities: [],
      sensitivePaths: [],
      truncated: false,
    });
  });

  it('relève setuid et setgid sur les fichiers, pas sur les dossiers', () => {
    const inventory = inventoryOf(
      entry('/usr/bin/su', { mode: 0o4755 }),
      entry('/usr/bin/wall', { mode: 0o2755 }),
      entry('/var/mail', { type: 'directory', mode: 0o2775 }),
    );
    expect(inventory.setuid).toEqual(['/usr/bin/su']);
    expect(inventory.setgid).toEqual(['/usr/bin/wall']);
  });

  it('relève les périphériques, les capacités et ce qui est modifiable par tous', () => {
    const inventory = inventoryOf(
      entry('/dev/x', { type: 'character-device', mode: 0o600 }),
      entry('/dev/y', { type: 'block-device', mode: 0o600 }),
      entry('/usr/bin/ping', { mode: 0o755, capabilities: true }),
      entry('/usr/share/x', { mode: 0o666 }),
      entry('/srv/partage', { type: 'directory', mode: 0o777 }),
    );
    expect(inventory.devices).toEqual(['/dev/x', '/dev/y']);
    expect(inventory.capabilities).toEqual(['/usr/bin/ping']);
    expect(inventory.worldWritable).toEqual(['/usr/share/x', '/srv/partage']);
  });

  it('relève les fichiers sous un chemin sensible, pas un dossier vide', () => {
    const inventory = inventoryOf(
      entry('/etc/cron.d', { type: 'directory', mode: 0o755 }),
      entry('/etc/cron.d/backup'),
    );
    expect(inventory.sensitivePaths).toEqual(['/etc/cron.d/backup']);
  });

  it.each([
    ['absolu', '/etc/cron.d'],
    ['relatif', '../../../etc/sudoers.d'],
    ['relatif qui remonte au-delà de la racine', '../../../../../../etc/cron.d'],
  ])('relève un lien symbolique %s vers un chemin sensible', (_label, target) => {
    const inventory = inventoryOf(entry('/usr/share/acme/hook', { type: 'symlink', mode: 0o777, linkTarget: target }));
    expect(inventory.sensitivePaths).toEqual(['/usr/share/acme/hook']);
  });

  it('relève une entrée placée sous un lien symbolique du même paquet', () => {
    const inventory = inventoryOf(
      entry('/usr/share/acme', { type: 'symlink', mode: 0o777, linkTarget: '/opt/acme' }),
      entry('/usr/share/acme/x'),
    );
    expect(inventory.sensitivePaths).toEqual(['/usr/share/acme/x']);
  });

  it(`borne chaque liste à ${MAX_LISTED_PATHS} entrées et le signale`, () => {
    const builder = new InventoryBuilder();
    for (let index = 0; index < MAX_LISTED_PATHS + 5; index += 1)
      builder.add(entry(`/usr/bin/s${index}`, { mode: 0o4755 }));
    const inventory = builder.build();
    expect(inventory.setuid).toHaveLength(MAX_LISTED_PATHS);
    expect(inventory.truncated).toBe(true);
    expect(inventory.entries).toBe(MAX_LISTED_PATHS + 5);
  });
});
