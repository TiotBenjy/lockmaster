import { describe, expect, it } from 'vitest';
import type { InstalledEntry } from '#domain/content-inventory.js';
import { InventoryBuilder, installedPath, MAX_LISTED_PATHS } from '#formats/common/inventory.js';
import { isSensitivePath } from '#formats/common/sensitive-paths.js';

// Inventaire du contenu installé (docs/03 §2.1, règle `sensitive-content` de docs/04 §3, SEC-02).

function entry(path: string, patch: Partial<InstalledEntry> = {}): InstalledEntry {
  return { path, type: 'file', mode: 0o644, xattrs: [], userIsRoot: true, groupIsRoot: true, ...patch };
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
    '/etc/passwd',
    '/etc/shadow',
    '/etc/group',
    '/etc/nsswitch.conf',
    '/etc/fstab',
    '/usr/lib/tmpfiles.d/x.conf',
    '/etc/sysusers.d/x.conf',
    '/etc/sysctl.d/99-x.conf',
    '/etc/sysctl.conf',
    '/usr/lib/binfmt.d/x.conf',
    '/lib/modules/6.1.0/extra/x.ko',
    '/etc/update-motd.d/99-x',
    '/etc/logrotate.d/x',
    '/etc/kernel/postinst.d/x',
    '/etc/initramfs-tools/hooks/x',
    '/etc/grub.d/40_x',
    '/boot/vmlinuz',
    '/etc/default/grub',
    '/etc/sysconfig/x',
    '/etc/periodic/daily/x',
    '/etc/local.d/x.start',
    '/etc/conf.d/x',
    '/etc/doas.d/x.conf',
    '/etc/network/if-up.d/x',
    '/etc/dhcp/dhclient-exit-hooks.d/x',
    '/usr/share/dbus-1/system-services/x.service',
    '/etc/dbus-1/system.d/x.conf',
    '/usr/lib/rpm/macros.d/macros.x',
    '/var/lib/dpkg/info/x.postinst',
    '/lib/apk/db/installed',
    '/usr/sbin/policy-rc.d',
    '/etc/alternatives/x',
    '/etc/ssl/certs/x.pem',
    '/usr/local/share/ca-certificates/x.crt',
    '/usr/share/ca-certificates/x.crt',
    '/usr/local/bin/ls',
    '/usr/lib/python3/dist-packages/zz.pth',
    '/usr/lib/python3.11/site-packages/zz.pth',
    '/usr/lib64/python3.9/site-packages/sitecustomize.py',
    '/usr/lib/python3.12/usercustomize.py',
    '/etc/python3.11/sitecustomize.py',
    '/usr/lib/python3.9/site-packages/dnf-plugins/x.py',
    '/usr/lib64/libdnf5/plugins/x.so',
    '/usr/lib/apk/db/installed',
    '/etc/selinux/config',
    '/etc/apparmor.d/x',
    '/etc/xinetd.d/x',
    '/etc/inetd.conf',
    '/etc/acpi/events/x',
    '/etc/ppp/ip-up.d/x',
    '/var/lib/polkit-1/localauthority/50-local.d/x.pkla',
    '/usr/lib/environment.d/x.conf',
    '/usr/bin/apt.py',
    '/usr/sbin/dnf.pyc',
    '/bin/x.so',
    '/usr/bin/apt/__init__.py',
    '/usr/lib/python3.11/apt.py',
    '/usr/lib/python3.11/lib-dynload/sitecustomize.py',
    '/usr/lib/python3/apt/__init__.py',
    '/etc/perl/Debconf/Db.pm',
  ])('sensible : %s', (path) => {
    expect(isSensitivePath(path)).toBe(true);
  });

  it.each([
    '/usr/bin/hello',
    '/etc/hello.conf',
    '/usr/share/doc/x',
    '/etc/c',
    '/var/lib/x',
    '/usr/lib/python3/dist-packages/torch/models/resnet.pth',
    '/usr/lib/python3/dist-packages/acme/site.py',
    '/usr/lib64/python3.9/site-packages/acme/__init__.py',
    '/usr/bin/apt-get',
  ])('ordinaire : %s', (path) => {
    expect(isSensitivePath(path)).toBe(false);
  });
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
      extendedAttributes: [],
      sensitivePaths: [],
      sensitiveWritable: [],
      nonRootOwned: [],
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
      entry('/usr/bin/ping', { mode: 0o755, xattrs: ['security.capability'] }),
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

  describe('liens durs', () => {
    it('relève le mode setuid porté par l en-tête du lien dur', () => {
      const inventory = inventoryOf(
        entry('/usr/bin/tool', { mode: 0o755 }),
        entry('/usr/bin/tool2', { type: 'hardlink', mode: 0o4755, linkTarget: './usr/bin/tool' }),
      );
      expect(inventory.setuid).toEqual(['/usr/bin/tool2']);
    });

    it('reprend les faits de la cible et la sensibilité du chemin du lien', () => {
      const inventory = inventoryOf(
        entry('/usr/bin/su', { mode: 0o4755 }),
        entry('/etc/cron.daily/su', { type: 'hardlink', mode: 0o644, linkTarget: 'usr/bin/su' }),
      );
      expect(inventory.setuid).toEqual(['/usr/bin/su', '/etc/cron.daily/su']);
      expect(inventory.sensitivePaths).toEqual(['/etc/cron.daily/su']);
    });

    it.each([
      ['un fichier absent de l archive', 'usr/bin/bash'],
      ['un dossier', 'usr/share'],
      ['un chemin qui remonte', '../etc/shadow'],
    ])('refuse un lien dur vers %s (FORMAT_INVALID)', (_label, target) => {
      const builder = new InventoryBuilder();
      builder.add(entry('/usr/share', { type: 'directory', mode: 0o755 }));
      expect(() => builder.add(entry('/usr/share/x', { type: 'hardlink', mode: 0o4777, linkTarget: target }))).toThrow(
        expect.objectContaining({ code: 'FORMAT_INVALID' }),
      );
    });
  });

  describe('chemins sensibles modifiables par d autres que root', () => {
    it.each([
      ['un dossier sensible collant et ouvert à tous', '/etc/profile.d', 0o1777],
      ['un dossier sensible modifiable par le groupe', '/etc/cron.d', 0o775],
      ['un dossier qui contient des chemins sensibles', '/etc', 0o777],
      ['la racine', '/', 0o775],
      ['un dossier d exécutables', '/usr/bin', 0o775],
      ['un dossier de la bibliothèque Python', '/usr/lib/python3.11/lib-dynload', 0o777],
    ])('relève %s', (_label, path, mode) => {
      expect(inventoryOf(entry(path, { type: 'directory', mode })).sensitiveWritable).toEqual([path]);
    });

    it('relève un fichier sensible modifiable par le groupe', () => {
      expect(inventoryOf(entry('/etc/cron.d/x', { mode: 0o664 })).sensitiveWritable).toEqual(['/etc/cron.d/x']);
    });

    it('ne relève ni /tmp ni un lien symbolique', () => {
      const inventory = inventoryOf(
        entry('/tmp', { type: 'directory', mode: 0o1777 }),
        entry('/usr/lib/x', { type: 'symlink', mode: 0o777, linkTarget: 'y' }),
      );
      expect(inventory.sensitiveWritable).toEqual([]);
      expect(inventory.worldWritable).toEqual([]);
    });
  });

  it('relève les attributs étendus autres que user.* et les capacités', () => {
    const inventory = inventoryOf(
      entry('/usr/bin/t', { xattrs: ['system.posix_acl_access'] }),
      entry('/usr/bin/u', { xattrs: ['security.selinux'] }),
      entry('/usr/bin/v', { xattrs: ['user.comment'] }),
      entry('/usr/bin/ping', { xattrs: ['security.capability'] }),
    );
    expect(inventory.extendedAttributes).toEqual(['/usr/bin/t', '/usr/bin/u']);
    expect(inventory.capabilities).toEqual(['/usr/bin/ping']);
  });

  it('relève un propriétaire ou un groupe modifiable qui n est pas root, hors des dossiers de données', () => {
    const inventory = inventoryOf(
      entry('/usr/sbin/outil', { mode: 0o755, userIsRoot: false }),
      entry('/usr/sbin/partage', { mode: 0o775, groupIsRoot: false }),
      entry('/usr/sbin/lecture', { mode: 0o755, groupIsRoot: false }),
      entry('/var/lib/demo', { type: 'directory', mode: 0o750, userIsRoot: false }),
      entry('/srv/demo', { userIsRoot: false }),
    );
    expect(inventory.nonRootOwned).toEqual(['/usr/sbin/outil', '/usr/sbin/partage']);
  });

  it('refuse un chemin plus long que PATH_MAX et borne la mémoire gardée', () => {
    expect(() => inventoryOf(entry(`/usr/${'a'.repeat(4100)}`))).toThrow(
      expect.objectContaining({ code: 'FORMAT_LIMIT_EXCEEDED' }),
    );
    const builder = new InventoryBuilder({ maxRetainedBytes: 1000 });
    expect(() => {
      for (let index = 0; index < 20; index += 1) builder.add(entry(`/usr/lib/fichier-${index}`));
    }).toThrow(expect.objectContaining({ code: 'FORMAT_LIMIT_EXCEEDED' }));
  });

  it('sans liens durs (RPM) : refuse un lien dur et ne garde aucun fichier en mémoire', () => {
    const builder = new InventoryBuilder({ hardlinks: false, maxRetainedBytes: 1000 });
    for (let index = 0; index < 100; index += 1) builder.add(entry(`/usr/lib/fichier-${index}`));
    expect(() => builder.add(entry('/usr/bin/b', { type: 'hardlink', linkTarget: 'usr/lib/fichier-1' }))).toThrow(
      expect.objectContaining({ code: 'FORMAT_INVALID' }),
    );
  });
});
