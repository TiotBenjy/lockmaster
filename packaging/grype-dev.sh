#!/bin/sh
# Prépare Grype pour le développement et les tests e2e (docs/10, « Grype réel »), dans out/grype/ (ignoré
# par git) :
#   out/grype/bin/grype   binaire épinglé, vérifié par SHA-256 (packaging/versions.env) ;
#   out/grype/db/         base de vulnérabilités officielle, seulement avec --db (environ 4 Gio).
# L'analyse ne télécharge jamais la base (SEC-15) ; en service, le job feeds.refresh la met à jour dans
# vulndb/gen-* (lien current). Ce script est manuel et installe directement dans out/grype/db, que les tests
# e2e donnent comme dossier de base au client d'analyse.
# Usage : sh packaging/grype-dev.sh [--db]
set -eu
. "$(dirname "$0")/lib.sh"

with_db=no
case "${1:-}" in
  "") ;;
  --db) with_db=yes ;;
  *) die "option inconnue : $1 (seule --db existe)" ;;
esac

root="$repo_root/out/grype"
mkdir -p "$root/bin" "$root/db"
tarball=$(grype_tarball "$(target_arch)")
tar -xzf "$tarball" -C "$root/bin" grype
"$root/bin/grype" version

if [ "$with_db" = yes ]; then
  # Dossier vide pour HOME, configuration et répertoire courant : aucun .grype.yaml du poste n'est lu.
  empty=$(mktemp -d)
  trap 'rm -rf "$empty"' EXIT INT TERM
  cd "$empty"
  env -i PATH=/usr/bin:/bin HOME="$empty" XDG_CONFIG_HOME="$empty" XDG_CONFIG_DIRS="$empty" \
    ${HTTPS_PROXY:+HTTPS_PROXY="$HTTPS_PROXY"} ${SSL_CERT_FILE:+SSL_CERT_FILE="$SSL_CERT_FILE"} \
    TMPDIR="${TMPDIR:-/tmp}" GRYPE_CHECK_FOR_APP_UPDATE=false GRYPE_DB_CACHE_DIR="$root/db" \
    "$root/bin/grype" db update
fi
