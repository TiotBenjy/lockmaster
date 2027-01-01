/**
 * Fichiers listés dans primary.xml : règle de cr_is_primary (createrepo_c, src/misc.h). `bin/` est cherché
 * n'importe où dans le chemin : `/usr/bin/x`, mais aussi `/opt/outil/bin/x` et `/usr/share/cabin/x`.
 */
export function isPrimaryFile(path: string): boolean {
  return path.startsWith('/etc/') || path === '/usr/lib/sendmail' || path.includes('bin/');
}
