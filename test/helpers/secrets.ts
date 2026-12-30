import { randomBytes } from 'node:crypto';

// Secrets de test tirés à chaque exécution : aucun mot de passe en clair dans les fichiers suivis, qu'un
// détecteur de secrets (GitGuardian) signalerait, et un test qui cherche le secret en base ne peut pas
// réussir par hasard sur une valeur connue.

/** Mot de passe aléatoire de 24 caractères (base64url), conforme à la politique de longueur. */
export function testPassword(): string {
  return randomBytes(18).toString('base64url');
}
