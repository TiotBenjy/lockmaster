#!/bin/sh
# Proxy inverse d'administration (deploy/proxy/, docs/08 §4) avec de vrais conteneurs :
#  - compose, profil proxy : l'application journalise l'adresse de deux clients et ignore le
#    X-Forwarded-For forgé ; TLS 1.2 sans suite faible ;
#  - proxy devant un faux serveur, réseau IPv4 et IPv6 : en-têtes forgés écrasés ou retirés, limite par
#    /64 IPv6 et par IPv4 (mappée comprise), journaux sans chaîne de requête ni Referer ;
#  - Podman : proxy activé par socket (quadlet) sur un réseau interne : adresses de l'hôte conservées ;
#  - nginx -t sur la configuration d'un proxy installé sur l'hôte.
# L'application est observée par son journal (`req.ip`), la même adresse que celle de l'audit.
# Ports de l'hôte utilisés, sur la boucle locale seulement : 8080, 19443 et 9443 (Podman).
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
export LOCKMASTER_PROXY_ADDRESS=10.213.91.250 COMPOSE_PROFILES=proxy
# compose.yaml écrit « ${ADMIN_HTTPS_PORT}:9443 » : l'adresse limite ici la publication à la boucle locale.
admin_port=19443
export ADMIN_HTTPS_PORT=127.0.0.1:$admin_port
# Réseau interne du proxy activé par socket, et réseau à double pile des essais devant le faux serveur.
socket_subnet=10.213.93.0/24 socket_proxy=10.213.93.250
echo_subnet=10.213.92.0/24 echo_proxy=10.213.92.250
echo_subnet6=fd6d:6c6b:6d36::/48 echo_proxy6=fd6d:6c6b:6d36::250

ports="8080 $admin_port"
[ "$engine" = podman ] && ports="$ports 9443"
for port in $ports; do
  if ss -Hltn "sport = :$port" | grep -q .; then die "port $port déjà utilisé"; fi
done

# L'image de l'application doit déjà exister ici : compose irait sinon la chercher sur le registre, et le test
# porterait sur une autre construction que celle du dépôt.
if ! "$engine" image inspect "$image" >/dev/null 2>&1; then
  # Docker reçoit par save/load l'image construite par podman (pnpm image).
  if [ "$engine" = docker ] && podman image inspect "$image" >/dev/null 2>&1; then
    podman save "$image" | docker load -q >/dev/null
  else
    die "image $image absente : la construire (pnpm image) ou la désigner par LOCKMASTER_IMAGE"
  fi
fi

mkdir -p "$out"
work=$(mktemp -d "$out/proxy-$engine.XXXXXX")
activation_pid=
cleanup() {
  for container in socket-proxy holder echo-proxy upstream; do
    "$engine" rm -f "$project-$container" >/dev/null 2>&1 || true
  done
  [ -z "$activation_pid" ] || kill "$activation_pid" 2>/dev/null || true
  compose down -v >/dev/null 2>&1 || true
  for network in echo admin; do
    "$engine" network rm "$project-$network" >/dev/null 2>&1 || true
  done
  "$engine" run --rm --user 0 --network none -v "$work:/w:z" --entrypoint sh "$image" -c 'rm -rf /w/*' >/dev/null 2>&1 || true
  rmdir "$work" 2>/dev/null || true
}
compose() { "$engine" compose -f "$work/compose.yaml" -p "$project" "$@"; }
trap cleanup EXIT INT TERM

cp "$repo_root/deploy/compose.yaml" "$repo_root/deploy/gen-test-cert.sh" "$work/"
cp -R "$repo_root/deploy/nginx" "$repo_root/deploy/proxy" "$work/"
rm -rf "$work/proxy/tls"
sed "s/^trusted_proxies = \[\]/trusted_proxies = [\"$LOCKMASTER_PROXY_ADDRESS\", \"$socket_proxy\"]/" \
  "$repo_root/deploy/lockmaster.example.toml" >"$work/lockmaster.toml"
chmod 0644 "$work/lockmaster.toml" "$work"/proxy/nginx-*
grep -q "^trusted_proxies = \[\"$LOCKMASTER_PROXY_ADDRESS\"" "$work/lockmaster.toml" || die "trusted_proxies non renseigné"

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

check "application jointe à travers le proxy" wait_through "https://127.0.0.1:$admin_port"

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
curl -sk -m 20 -o /dev/null --interface 127.0.0.2 "https://127.0.0.1:$admin_port/published" || true
echo "info : port publié du proxy, client 127.0.0.2 vu comme $(seen /published)"

# tls12 SUITE : négociation TLS 1.2 avec cette seule suite (le certificat de test est ECDSA).
tls12() {
  openssl s_client -connect "127.0.0.1:$admin_port" -tls1_2 -cipher "$1:@SECLEVEL=0" </dev/null
}
check "TLS 1.2 : suite ECDHE avec chiffrement authentifié acceptée" tls12 ECDHE-ECDSA-AES128-GCM-SHA256
refuse "TLS 1.2 : suite CBC refusée" tls12 ECDHE-ECDSA-AES128-SHA

# run_proxy NOM MODELE OPTIONS... : le proxy livré, avec les options du quadlet et de compose.
run_proxy() {
  name=$1 template=$2
  shift 2
  "$engine" run --name "$name" --user 101:101 \
    -e NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1 -e 'NGINX_ENVSUBST_FILTER=^NGINX_LOCAL_' \
    -v "$work/proxy/nginx-main.conf:/etc/nginx/nginx.conf:ro,z" \
    -v "$template:/etc/nginx/templates/default.conf.template:ro,z" \
    -v "$work/proxy/tls:/etc/nginx/tls:ro,z" \
    --read-only --tmpfs /tmp --tmpfs /var/cache/nginx --tmpfs /etc/nginx/conf.d:mode=1777 \
    --cap-drop ALL --security-opt no-new-privileges "$@" "$nginx"
}

# Devant un faux serveur qui répète les en-têtes reçus : ce que l'application ne journalise pas.
cat >"$work/upstream.conf" <<'CONF'
server {
    listen 8080;
    location / {
        return 200 "xff=$http_x_forwarded_for xfp=$http_x_forwarded_proto xfh=$http_x_forwarded_host fwd=$http_forwarded";
    }
}
CONF
chmod 0644 "$work/upstream.conf"
check "réseau à double pile" "$engine" network create --internal --ipv6 \
  --subnet "$echo_subnet" --subnet "$echo_subnet6" "$project-echo"
"$engine" run -d --name "$project-upstream" --network "$project-echo" --network-alias lockmaster \
  -v "$work/upstream.conf:/etc/nginx/conf.d/default.conf:ro,z" "$nginx" >/dev/null

# start_echo_proxy MODELE : (re)lance le proxy devant le faux serveur.
start_echo_proxy() {
  "$engine" rm -f "$project-echo-proxy" >/dev/null 2>&1 || true
  run_proxy "$project-echo-proxy" "$1" -d --network "$project-echo" \
    --ip "$echo_proxy" --ip6 "$echo_proxy6" >/dev/null
}
# from IPV4 IPV6 ARGUMENTS_CURL... : un client du réseau, avec ces adresses.
from() {
  address4=$1 address6=$2
  shift 2
  "$engine" run --rm --network "$project-echo" --ip "$address4" --ip6 "$address6" --entrypoint curl "$nginx" -sk "$@"
}
first4=10.213.92.11 first6=fd6d:6c6b:6d36:1::a
neighbour4=10.213.92.12 neighbour6=fd6d:6c6b:6d36:1:ffff::b
other4=10.213.92.13 other6=fd6d:6c6b:6d36:2::c

start_echo_proxy "$work/proxy/nginx-container.conf.template"
sleep 2
for family in 4 6; do
  if [ "$family" = 4 ]; then
    url="https://$echo_proxy:9443" client=$first4
  else
    url="https://[$echo_proxy6]:9443" client=$first6
  fi
  received=$(from "$first4" "$first6" -m 20 -H "X-Forwarded-For: $forged" -H 'X-Forwarded-Proto: http' \
    -H 'X-Forwarded-Host: forged.example' -H "Forwarded: for=$forged" \
    -H 'Referer: https://idp.example/?token=REFERER-SECRET' "$url/query-path?code=QUERY-SECRET" || true)
  expect "IPv$family : en-têtes forgés écrasés ou retirés" "xff=$client xfp=https xfh= fwd=" "$received"
done

# Limite de connexions : le faux serveur en pause, 64 requêtes d'un même client restent en cours.
status_of() { # IPV4 IPV6 URL : code HTTP, 000 si la requête est encore en cours après 4 s
  from "$1" "$2" -m 4 -o /dev/null -w '%{http_code}' "$3/probe" || true
}
# Arrêt immédiat : nginx attendrait la fin des requêtes en cours.
drop_holder() {
  "$engine" kill "$project-holder" >/dev/null 2>&1 || true
  "$engine" rm -f "$project-holder" >/dev/null 2>&1 || true
}
hold_requests() { # URL
  drop_holder
  "$engine" run -d --name "$project-holder" --network "$project-echo" --ip "$first4" --ip6 "$first6" \
    --entrypoint curl "$nginx" -sk --http1.1 -m 120 --parallel --parallel-immediate --parallel-max 64 \
    "$1/hold[1-64]" >/dev/null
  sleep 3
}
from_holder() { # URL
  "$engine" exec "$project-holder" curl -sk -m 4 -o /dev/null -w '%{http_code}' "$1/probe" || true
}

"$engine" pause "$project-upstream" >/dev/null
url6="https://[$echo_proxy6]:9443"
hold_requests "$url6"
expect "limite IPv6 : témoin, le client lui-même est refusé" 429 "$(from_holder "$url6")"
expect "limite IPv6 : une autre adresse du même /64 est refusée" 429 "$(status_of "$neighbour4" "$neighbour6" "$url6")"
expect "limite IPv6 : un autre /64 passe" 000 "$(status_of "$other4" "$other6" "$url6")"
drop_holder

url4="https://$echo_proxy:9443"
hold_requests "$url4"
expect "limite IPv4 : témoin, le client lui-même est refusé" 429 "$(from_holder "$url4")"
expect "limite IPv4 : une autre adresse passe" 000 "$(status_of "$neighbour4" "$neighbour6" "$url4")"
drop_holder

# Socket commun aux deux familles (unité .socket modifiée) : les IPv4 arrivent mappées en IPv6 et ne
# doivent pas tomber toutes dans le même /64.
sed -e '/^ *listen 9443 ssl;/d' -e 's/listen \[::\]:9443 ssl;/listen [::]:9443 ssl ipv6only=off;/' \
  "$work/proxy/nginx-container.conf.template" >"$work/dual-stack.conf.template"
chmod 0644 "$work/dual-stack.conf.template"
"$engine" unpause "$project-upstream" >/dev/null
start_echo_proxy "$work/dual-stack.conf.template"
sleep 2
expect_match "IPv4 mappée : le proxy la voit bien mappée" "xff=::ffff:$first4 " "$(from "$first4" "$first6" -m 20 "$url4/headers" || true)"
"$engine" pause "$project-upstream" >/dev/null
hold_requests "$url4"
expect "limite IPv4 mappée : témoin, le client lui-même est refusé" 429 "$(from_holder "$url4")"
expect "limite IPv4 mappée : une autre adresse passe" 000 "$(status_of "$neighbour4" "$neighbour6" "$url4")"
drop_holder
"$engine" unpause "$project-upstream" >/dev/null

# Journaux du proxy, faux serveur arrêté : une erreur de relais est le cas qui écrit la ligne de requête.
start_echo_proxy "$work/proxy/nginx-container.conf.template"
sleep 2
from "$first4" "$first6" -m 20 -o /dev/null "$url4/query-path?code=QUERY-SECRET" || true
"$engine" stop "$project-upstream" >/dev/null
sleep 12
from "$first4" "$first6" -m 20 -o /dev/null -H 'Referer: https://idp.example/?token=REFERER-SECRET' \
  "$url4/failed-path?code=QUERY-SECRET" || true
logs=$("$engine" logs "$project-echo-proxy" 2>&1)
expect_match "journal d'accès : chemin et adresse" "\"ip\":\"$first4\".*\"path\":\"/query-path\"" "$logs"
expect_match "journal d'accès : échec de relais" '"path":"/failed-path".*"status":50[24]' "$logs"
if echo "$logs" | grep -Eq 'QUERY-SECRET|REFERER-SECRET'; then
  fail "journaux du proxy : chaîne de requête ou Referer écrits"
else
  ok "journaux du proxy : ni chaîne de requête ni Referer"
fi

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
  cp -R "$repo_root"/deploy/quadlet/lockmaster/* "$repo_root"/deploy/proxy/quadlet/* "$work/units/"
  rm "$work/units/lockmaster-proxy.socket"
  units=$(QUADLET_UNIT_DIRS="$work/units" "$generator" -dryrun -user 2>/dev/null) || fail "quadlet -dryrun"
  expect_match "quadlet : l'application rejoint le réseau du proxy" \
    '^ExecStart=.*--name lockmaster .*--network lockmaster-admin' "$units"
  expect_match "quadlet : proxy généré" '^ExecStart=.*--name proxy .*--ip 10.213.78.250' "$units"

  # Le proxy activé par socket, sur un réseau interne partagé avec la seule application. Les sockets
  # d'essai sont sur la boucle locale : le modèle copié écoute aux mêmes adresses pour les reprendre.
  compose rm -sf proxy >/dev/null 2>&1
  check "réseau interne du proxy" podman network create --internal --subnet "$socket_subnet" "$project-admin"
  check "application raccordée au réseau du proxy" podman network connect --alias lockmaster \
    "$project-admin" "$(compose ps -q lockmaster 2>/dev/null | tail -1)"
  sed -e 's/listen 9443 ssl;/listen 127.0.0.1:9443 ssl;/' -e 's/listen \[::\]:9443 ssl;/listen [::1]:9443 ssl;/' \
    "$work/proxy/nginx-container.conf.template" >"$work/loopback.conf.template"
  chmod 0644 "$work/loopback.conf.template"
  systemd-socket-activate -l 127.0.0.1:9443 -l '[::1]:9443' podman run --rm --name "$project-socket-proxy" \
    --user 101:101 --network "$project-admin" --ip "$socket_proxy" \
    -e 'NGINX=3;4;' -e NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1 -e 'NGINX_ENVSUBST_FILTER=^NGINX_LOCAL_' \
    -v "$work/proxy/nginx-main.conf:/etc/nginx/nginx.conf:ro,z" \
    -v "$work/loopback.conf.template:/etc/nginx/templates/default.conf.template:ro,z" \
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
  curl -sk -m 20 -o /dev/null -H "X-Forwarded-For: $forged" 'https://[::1]:9443/socket-v6' ||
    fail "socket : client IPv6 sans réponse"
  expect "socket : adresse réelle du client ::1" ::1 "$(seen /socket-v6)"
  expect "socket : le proxy n'a aucune route vers l'extérieur" 0 \
    "$(podman exec "$project-socket-proxy" ip route | grep -c '^default' || true)"
fi

finish
