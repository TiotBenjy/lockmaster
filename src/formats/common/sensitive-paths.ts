// Chemins qui donnent la main à root sans script mainteneur (docs/03 §2.1, règle `sensitive-content`,
// SEC-02) : exécutés ou lus en root (tâches planifiées, hooks, unités, réglages du noyau), comptes,
// confiance du gestionnaire de paquets et de TLS. La mise en revue est le seul effet : un faux positif ne
// coûte qu'une décision humaine, un oubli publie sans revue.

/**
 * Un préfixe sans `/` final couvre aussi les noms qui le prolongent (`/etc/cron` couvre `/etc/cron.d/`
 * et `/etc/crontab`) ; avec `/` final, le dossier lui-même et son contenu.
 */
const SENSITIVE_PREFIXES: readonly string[] = [
  // Tâches planifiées et exécution à la connexion ou au démarrage.
  '/etc/cron',
  '/etc/anacrontab',
  '/var/spool/cron/',
  '/etc/periodic/',
  '/etc/init.d/',
  '/etc/inittab',
  '/etc/rc',
  '/etc/local.d/',
  '/etc/runlevels/',
  '/etc/conf.d/',
  '/etc/profile',
  '/etc/bash.bashrc',
  '/etc/environment',
  '/etc/update-motd.d/',
  '/etc/logrotate',
  '/etc/xdg/autostart/',
  '/etc/X11/Xsession.d/',
  '/etc/acpi/',
  '/etc/ppp/',
  '/etc/xinetd',
  '/etc/inetd.conf',
  '/root/',
  // Comptes, authentification, élévation.
  '/etc/passwd',
  '/etc/shadow',
  '/etc/group',
  '/etc/gshadow',
  '/etc/subuid',
  '/etc/subgid',
  '/etc/nsswitch.conf',
  '/etc/login.defs',
  '/etc/sudoers',
  '/etc/doas',
  '/etc/pam.d/',
  '/etc/security/',
  '/etc/ssh/',
  '/etc/polkit-1/',
  '/usr/share/polkit-1/',
  '/var/lib/polkit-1/',
  '/etc/selinux/',
  '/etc/apparmor',
  '/etc/fstab',
  // Éditeur de liens, noyau, systemd, udev, D-Bus.
  '/etc/ld.so.preload',
  '/etc/ld.so.conf',
  '/usr/lib/environment.d/',
  '/etc/udev/',
  '/lib/udev/',
  '/usr/lib/udev/',
  '/etc/systemd/',
  '/lib/systemd/',
  '/usr/lib/systemd/',
  '/etc/tmpfiles.d/',
  '/usr/lib/tmpfiles.d/',
  '/lib/tmpfiles.d/',
  '/etc/sysusers.d/',
  '/usr/lib/sysusers.d/',
  '/lib/sysusers.d/',
  '/etc/sysctl',
  '/usr/lib/sysctl.d/',
  '/lib/sysctl.d/',
  '/etc/binfmt.d/',
  '/usr/lib/binfmt.d/',
  '/lib/binfmt.d/',
  '/etc/modprobe.d/',
  '/lib/modprobe.d/',
  '/usr/lib/modprobe.d/',
  '/etc/modules',
  '/usr/lib/modules-load.d/',
  '/lib/modules',
  '/usr/lib/modules/',
  '/etc/dbus-1/',
  '/usr/share/dbus-1/',
  '/etc/NetworkManager/dispatcher.d/',
  '/etc/network/',
  '/etc/dhcp/',
  // Démarrage et noyau installé.
  '/boot/',
  '/etc/kernel/',
  '/usr/lib/kernel/',
  '/etc/initramfs-tools/',
  '/usr/share/initramfs-tools/',
  '/etc/dracut.conf',
  '/usr/lib/dracut/',
  '/etc/grub.d/',
  '/etc/default/',
  '/etc/sysconfig/',
  // Gestionnaires de paquets : sources, clés, bases, scripts d'autres paquets.
  '/etc/apt/',
  '/etc/dpkg/',
  '/var/lib/dpkg/',
  '/usr/sbin/policy-rc.d',
  '/etc/alternatives/',
  '/etc/yum.repos.d/',
  '/etc/yum/',
  '/etc/dnf/',
  '/etc/rpm/',
  '/usr/lib/rpm/',
  '/var/lib/rpm/',
  '/usr/lib/sysimage/',
  '/usr/lib/libdnf5/',
  '/usr/lib64/libdnf5/',
  '/usr/lib64/libdnf/',
  '/etc/apk/',
  '/lib/apk/',
  '/usr/lib/apk/',
  '/usr/share/keyrings/',
  // Confiance TLS.
  '/etc/ssl/',
  '/etc/pki/',
  '/usr/share/ca-certificates/',
  '/usr/local/share/ca-certificates/',
  // Interdit aux paquets par la Debian Policy, avant /usr dans le PATH de root.
  '/usr/local/',
  // Personnalisation de Python par Debian (sitecustomize.py, lu au démarrage de l'interpréteur).
  '/etc/python',
  // Premier dossier de @INC sur Debian, avant /usr/share/perl5 où vit debconf (dpkg-preconfigure, root).
  '/etc/perl/',
];

/**
 * Code que Python exécute au démarrage de tout interpréteur (documentation du module `site`,
 * « Site-specific configuration hook ») : lignes `import` des `.pth` d'un dossier de modules, et
 * `sitecustomize.py` / `usercustomize.py`. unattended-upgrade (Debian) et dnf 4 (Rocky 9) sont des
 * programmes Python lancés en root, comme les greffons dnf, chargés à chaque transaction.
 */
const PYTHON_STARTUP_HOOKS: readonly RegExp[] = [
  /^\/usr\/lib(?:64)?\/python3[^/]*\/(?:site|dist)-packages\/[^/]+\.pth$/,
  /^\/usr\/lib(?:64)?\/python3[^/]*\/(?:(?:site|dist)-packages\/)?(?:site|user)customize\.py$/,
  /^\/usr\/lib(?:64)?\/python3[^/]*\/site-packages\/dnf-plugins\//,
  // Python place en tête de sys.path le dossier du script lancé (`/usr/bin` pour unattended-upgrade et
  // dnf) : un module ou un paquet Python posé là passe devant le vrai.
  /^\/(?:usr\/)?s?bin\/(?:[^/]+\.(?:py|pyc|so)$|[^/]+\/)/,
  // La bibliothèque standard et lib-dynload précèdent site-packages et dist-packages dans sys.path.
  /^\/usr\/lib(?:64)?\/python3[^/]*\/(?!(?:site|dist)-packages(?:\/|$))/,
];

/**
 * Dossiers partagés que tout compte doit pouvoir lire et traverser : sans cela, plus rien ne marche hors de
 * root. rpm applique le mode livré pour `/` (aucun conflit déclaré avec `filesystem`), apk celui des autres ;
 * dpkg garde le mode d'un dossier existant. Liste décidée par le porteur (2027-01-01).
 */
const SHARED_DIRECTORIES: ReadonlySet<string> = new Set([
  '/',
  '/bin',
  '/etc',
  '/lib',
  '/usr',
  '/usr/bin',
  '/usr/lib',
  '/usr/lib64',
  '/usr/sbin',
  '/usr/share',
  '/var',
]);

/** Dossiers de données, où un propriétaire autre que root est l'usage (hors chemins sensibles). */
const DATA_PREFIXES: readonly string[] = ['/home', '/srv', '/tmp', '/var'];
/**
 * Dossiers où ces fichiers prennent effet : les modifier, c'est pouvoir les y déposer. Dossiers
 * d'exécutables, bibliothèque Python hors des dossiers de modules tiers, et ces dossiers eux-mêmes.
 */
const HOOK_DIRECTORIES: readonly RegExp[] = [
  /^\/(?:usr\/)?s?bin$/,
  /^\/usr\/lib(?:64)?\/python3[^/]*(?:\/(?:site|dist)-packages(?:\/dnf-plugins)?)?$/,
  /^\/usr\/lib(?:64)?\/python3[^/]*\/(?!(?:site|dist)-packages(?:\/|$))/,
];

export function isSensitivePath(path: string): boolean {
  const underPrefix = SENSITIVE_PREFIXES.some(
    (prefix) => path === prefix.replace(/\/$/, '') || path.startsWith(prefix),
  );
  return underPrefix || PYTHON_STARTUP_HOOKS.some((pattern) => pattern.test(path));
}

/** Dossier qui contient un chemin sensible (`/`, `/etc`, `/usr/lib`) : le modifier, c'est y écrire. */
export function containsSensitivePaths(directory: string): boolean {
  if (directory === '/' || HOOK_DIRECTORIES.some((pattern) => pattern.test(directory))) return true;
  return SENSITIVE_PREFIXES.some((prefix) => prefix.startsWith(`${directory}/`));
}

export function isSharedDirectory(path: string): boolean {
  return SHARED_DIRECTORIES.has(path);
}

export function isDataPath(path: string): boolean {
  return DATA_PREFIXES.some((prefix) => path === prefix || path.startsWith(`${prefix}/`));
}
