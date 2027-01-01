#!/bin/sh
# Proxy inverse d'administration (deploy/proxy/, docs/08 §4) avec de vrais conteneurs : l'application
# journalise l'adresse de chaque client, et ignore le X-Forwarded-For qu'il forge.
#  - compose, profil proxy : deux clients du réseau du proxy, deux adresses ; port publié en direct :
#    l'en-tête forgé est ignoré ;
#  - Podman : proxy activé par socket (quadlet) : deux adresses de l'hôte conservées ;
#  - nginx -t sur la configuration d'un proxy installé sur l'hôte.
# L'application est observée par son journal (`req.ip`), la même adresse que celle de l'audit.
# Ports de l'hôte utilisés : 8080, 19443 et 9443 (Podman) ; le 9443 écoute brièvement sur toutes les
# interfaces, comme l'unité .socket livrée.
# Usage : sh test/deliverables/proxy.sh podman|docker   (image : pnpm image, ou LOCKMASTER_IMAGE)
set -eu
. "$(dirname "$0")/lib.sh"

engine=${1:-}
case "$engine" in podman | docker) ;; *) die "usage : proxy.sh podman|docker" ;; esac
version=$(node -p "require('$repo_root/package.json').version")
export LOCKMASTER_IMAGE="${LOCKMASTER_IMAGE:-ghcr.io/tiotbenjy/lockmaster:$version}"
image=$LOCKMASTER_IMAGE
project="${LOCKMASTER_TEST_PROJECT:-lockmaster-test-proxy}-$engine"
nginx=$(pinned_image NGINX_UNPRIVILEGED)
forged=203.0.113.7

# Sous-réseau propre au test, pour ne pas heurter un déploiement en place.
export LOCKMASTER_EGRESS_SUBNET=10.213.91.0/24 LOCKMASTER_EGRESS_RANGE=10.213.91.0/25
export LOCKMASTER_PROXY_ADDRESS=10.213.91.250 ADMIN_HTTPS_PORT=19443 COMPOSE_PROFILES=proxy

ports="8080 19443"
[ "$engine" = podman ] && ports="$ports 9443"
for port in $ports; do
  if ss -Hltn "sport = :$port" | grep -q .; then die "port $port déjà utilisé"; fi
done

if [ "$engine" = docker ] && ! docker image inspect "$image" >/dev/null 2>&1; then
  podman save "$image" | docker load -q >/dev/null
fi

mkdir -p "$out"
work=$(mktemp -d "$out/proxy-$engine.XXXXXX")
activation_pid=
cleanup() {
  "$engine" rm -f "$project-socket-proxy" >/dev/null 2>&1 || true
  [ -z "$activation_pid" ] || kill "$activation_pid" 2>/dev/null || true
  compose down -v >/dev/null 2>&1 || true
  "$engine" run --rm --user 0 --network none -v "$work:/w:z" --entrypoint sh "$image" -c 'rm -rf /w/*' >/dev/null 2>&1 || true
  rmdir "$work" 2>/dev/null || true
}
compose() { "$engine" compose -f "$work/compose.yaml" -p "$project" "$@"; }
trap cleanup EXIT INT TERM

cp "$repo_root/deploy/compose.yaml" "$repo_root/deploy/gen-test-cert.sh" "$work/"
cp -R "$repo_root/deploy/nginx" "$repo_root/deploy/proxy" "$work/"
rm -rf "$work/proxy/tls"
sed "s/^trusted_proxies = \[\]/trusted_proxies = [\"$LOCKMASTER_PROXY_ADDRESS\"]/" \
  "$repo_root/deploy/lockmaster.example.toml" >"$work/lockmaster.toml"
chmod 0644 "$work/lockmaster.toml" "$work/proxy/nginx-container.conf.template" "$work/proxy/nginx-host.conf"
grep -q "^trusted_proxies = \[\"$LOCKMASTER_PROXY_ADDRESS\"\]" "$work/lockmaster.toml" || die "trusted_proxies non renseigné"

# Certificat de TEST du proxy, aux noms que lisent les deux configurations.
sh "$work/gen-test-cert.sh" "$work/proxy/tls" >/dev/null
for suffix in crt key; do
  cp "$work/proxy/tls/repo.$suffix" "$work/proxy/tls/lockmaster.$suffix"
  mv "$work/proxy/tls/repo.$suffix" "$work/proxy/tls/admin.$suffix"
done

(
  umask 077
  mkdir "$work/secrets"
  "$engine" run --rm --network none "$image" keys gen-master >"$work/secrets/master.key"
  "$engine" run --rm --network none "$image" keys gen-master >"$work/secrets/signer-master.key"
  od -An -N18 -tx1 /dev/urandom | tr -d ' \n' >"$work/secrets/admin_password"
  chmod 0400 "$work/secrets/"*
)
owner() { # UID FICHIERS...
  uid=$1
  shift
  if [ "$engine" = podman ]; then
    podman unshare chown "$uid" "$@"
  else
    for file in "$@"; do
      docker run --rm --user 0 --network none -v "$file:/f:z" --entrypoint chown "$image" "$uid" /f
    done
  fi
}
owner 10001 "$work/secrets/master.key" "$work/secrets/admin_password"
owner 10002 "$work/secrets/signer-master.key"

check "compose config avec le profil proxy" compose config -q
check "compose up -d signer" compose up -d signer
check "compose run lockmaster init" compose run --rm --no-deps \
  -v "$work/secrets/admin_password:/run/secrets/admin_password:ro,z" lockmaster \
  init --non-interactive --admin-password-file /run/secrets/admin_password
# --no-deps : clamav et sa base de signatures ne servent pas ici.
check "compose up -d lockmaster proxy" compose up -d --no-deps lockmaster proxy

# wait_through URL : l'application répond à travers le proxy.
wait_through() {
  for _ in $(seq 1 60); do
    [ "$(curl -sk -m 20 "$1/healthz" 2>/dev/null || true)" = ok ] && return 0
    sleep 1
  done
  return 1
}
# seen CHEMIN : adresse que l'application a journalisée pour la requête sur ce chemin.
seen() {
  for _ in $(seq 1 20); do
    address=$(compose logs --no-color lockmaster 2>/dev/null |
      grep -F "\"path\":\"$1\"" | sed -n 's/.*"ip":"\([^"]*\)".*/\1/p' | head -1)
    [ -n "$address" ] && break
    sleep 1
  done
  echo "$address"
}

check "application jointe à travers le proxy" wait_through "https://127.0.0.1:$ADMIN_HTTPS_PORT"

# Deux clients distincts du réseau du proxy, chacun avec un X-Forwarded-For forgé.
for client in 11 12; do
  "$engine" run --rm --network "${project}_egress" --ip "10.213.91.$client" --entrypoint curl "$nginx" \
    -sk -m 20 -o /dev/null -H "X-Forwarded-For: $forged" \
    "https://$LOCKMASTER_PROXY_ADDRESS:9443/client-$client" || fail "client $client : proxy injoignable"
  expect "client $client : adresse réelle, X-Forwarded-For forgé ignoré" "10.213.91.$client" "$(seen "/client-$client")"
done

# Port publié en direct : l'adresse vue n'est pas celle du proxy, l'en-tête n'est donc pas lu.
curl -s -m 20 -o /dev/null -H "X-Forwarded-For: $forged" http://127.0.0.1:8080/direct || true
direct=$(seen /direct)
expect_match "port direct : adresse journalisée" '^[0-9a-f.:]+$' "$direct"
if [ "$direct" = "$forged" ] || [ "$direct" = "$LOCKMASTER_PROXY_ADDRESS" ]; then
  fail "port direct : X-Forwarded-For lu, ou adresse du proxy de confiance ($direct)"
else
  ok "port direct : X-Forwarded-For forgé ignoré (adresse vue : $direct)"
fi

# Pour information, sans contrôle : le port publié du proxy masque ou non l'adresse selon le moteur.
curl -sk -m 20 -o /dev/null --interface 127.0.0.2 "https://127.0.0.1:$ADMIN_HTTPS_PORT/published" || true
echo "info : port publié du proxy, client 127.0.0.2 vu comme $(seen /published)"

# --user 0 : sur un hôte ordinaire, nginx démarre en root pour ouvrir le port 443.
if output=$("$engine" run --rm --network none --user 0 \
  -v "$work/proxy/nginx-host.conf:/etc/nginx/conf.d/default.conf:ro,z" \
  -v "$work/proxy/tls:/etc/nginx/tls:ro,z" "$nginx" nginx -t 2>&1); then
  ok "nginx -t : proxy installé sur l'hôte"
else
  fail "nginx -t : proxy installé sur l'hôte : $(plain "$output" | grep -F '[emerg]')"
fi

if [ "$engine" = podman ]; then
  generator=/usr/libexec/podman/quadlet
  mkdir "$work/units"
  cp "$repo_root/deploy/quadlet/lockmaster/lockmaster-egress.network" \
    "$repo_root/deploy/proxy/quadlet/lockmaster-proxy.container" "$work/units/"
  check "quadlet -dryrun : proxy" env QUADLET_UNIT_DIRS="$work/units" "$generator" -dryrun -user

  # Le proxy de compose laisse la place (même adresse fixe) à un proxy activé par socket, lancé avec les
  # options du quadlet : systemd-socket-activate ouvre le port sur l'hôte, comme l'unité .socket.
  compose rm -sf proxy >/dev/null 2>&1
  systemd-socket-activate -l 0.0.0.0:9443 podman run --rm --name "$project-socket-proxy" \
    --user 101:101 --network "${project}_egress" --ip "$LOCKMASTER_PROXY_ADDRESS" \
    -e 'NGINX=3;' -e NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1 -e 'NGINX_ENVSUBST_FILTER=^NGINX_LOCAL_' \
    -v "$work/proxy/nginx-container.conf.template:/etc/nginx/templates/default.conf.template:ro,z" \
    -v "$work/proxy/tls:/etc/nginx/tls:ro,z" \
    --read-only --tmpfs /tmp --tmpfs /var/cache/nginx --tmpfs /etc/nginx/conf.d:mode=1777 \
    --cap-drop ALL --security-opt no-new-privileges "$nginx" >"$work/proxy.log" 2>&1 &
  activation_pid=$!
  sleep 1
  if wait_through https://127.0.0.1:9443; then
    ok "socket : application jointe"
  else
    fail "socket : application injoignable ($(tail -5 "$work/proxy.log"))"
  fi
  for client in 2 3; do
    curl -sk -m 20 -o /dev/null --interface "127.0.0.$client" -H "X-Forwarded-For: $forged" \
      "https://127.0.0.1:9443/socket-$client" || fail "socket : client $client sans réponse"
    expect "socket : adresse réelle du client 127.0.0.$client" "127.0.0.$client" "$(seen "/socket-$client")"
  done
fi

finish
