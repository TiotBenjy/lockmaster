#!/bin/sh
# Critère de sortie M0 « paquets » (docs/09) : le .deb (Debian 12, 13) ou le .rpm (Rocky 9, 10) de out/
# est installé dans un conteneur dont systemd est le processus 1, puis :
#  - lockmaster serve sans init sort avec 78 et « exécuter lockmaster init » ;
#  - clé du signataire invalide : l'unité du signataire finit en échec (78) sans boucle de redémarrage ;
#  - socket du signataire activé, lockmaster init --non-interactive --admin-password-file (clé du
#    signataire root:root 0400, ping du signataire par activation), systemctl start lockmaster, /healthz ;
#  - séparation du signataire : fichiers illisibles pour lockmaster, socket refusé à un autre compte ;
#  - systemd-analyze verify, et security (signataire <= 1,0, application <= 2,0).
# Usage : sh test/deliverables/packages.sh DEBIAN_12|DEBIAN_13|ROCKY_9|ROCKY_10   (podman requis)
set -eu
. "$(dirname "$0")/lib.sh"

distro=${1:-}
case "$distro" in
  DEBIAN_12 | DEBIAN_13) package=$(ls "$out"/lockmaster_*_amd64.deb) ;;
  ROCKY_9 | ROCKY_10) package=$(ls "$out"/lockmaster-[0-9]*.x86_64.rpm) ;;
  *) die "usage : packages.sh DEBIAN_12|DEBIAN_13|ROCKY_9|ROCKY_10" ;;
esac
image=$(pinned_image "$distro")
name="lockmaster-test-packages-$(echo "$distro" | tr 'A-Z_' 'a-z-')"
file=$(basename "$package")

podman rm -f "$name" >/dev/null 2>&1 || true
trap 'podman rm -f "$name" >/dev/null 2>&1 || true' EXIT INT TERM

# systemd et curl d'abord, puis systemd devient le processus 1 ; le paquet s'installe ensuite, sous
# systemd, comme sur un hôte.
# label=disable, pour ce seul conteneur de test : sur un hôte SELinux en mode Enforcing, l'étiquette
# donnée au conteneur interdit le montage de /proc que systemd fait pour PrivateUsers=yes avec
# ProtectKernelTunables=yes (échec 226/NAMESPACE du signataire). L'unité livrée garde ce durcissement ;
# sans étiquette, le montage de out/ n'a pas besoin d'être réétiqueté (pas de :Z).
podman run -d --name "$name" --systemd=always --security-opt label=disable -v "$out:/pkgs:ro" "$image" sh -c '
  if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get -qq update && apt-get -qq install -y --no-install-recommends systemd systemd-sysv curl >/dev/null
  else
    dnf -y -q install systemd procps-ng >/dev/null
  fi
  exec /usr/lib/systemd/systemd' >/dev/null

x() { podman exec "$name" sh -c "$1"; }

state=
for _ in $(seq 1 180); do
  state=$(x 'systemctl is-system-running 2>/dev/null' || true)
  case "$state" in running | degraded) break ;; esac
  sleep 2
done
expect "$distro : systemd démarré" yes "$(case "$state" in running | degraded) echo yes ;; *) echo "$state" ;; esac)"

if x 'command -v apt-get' >/dev/null; then
  x "DEBIAN_FRONTEND=noninteractive apt-get -qq install -y --no-install-recommends /pkgs/$file >/tmp/install.log 2>&1" ||
    { x 'tail -30 /tmp/install.log'; die "installation de $file en échec"; }
else
  x "dnf -y -q install /pkgs/$file >/tmp/install.log 2>&1" ||
    { x 'tail -30 /tmp/install.log'; die "installation de $file en échec"; }
fi
ok "$distro : $file installé"

# serve sans init : 78 et message explicite.
output=$(x 'runuser -u lockmaster -- lockmaster serve --config /etc/lockmaster/lockmaster.toml 2>&1; echo "code=$?"' || true)
expect_match "serve sans init : code 78" 'code=78' "$output"
expect_match "serve sans init : « exécuter lockmaster init »" 'exécuter lockmaster init' "$output"

# Boucle de redémarrage (ADR-0018) : clé du signataire de la bonne taille mais invalide. signer serve sort
# en 78 dans ExecStart ; RestartPreventExitStatus=78 empêche le redémarrage automatique et
# StartLimitBurst borne les relances par le socket : l'unité finit en échec, sans base créée.
x 'umask 077 && head -c 44 /dev/zero | tr "\0" "!" >/etc/lockmaster-signer/master.key && echo >>/etc/lockmaster-signer/master.key && chmod 0400 /etc/lockmaster-signer/master.key'
check "clé invalide : systemctl enable --now lockmaster-signer.socket" x 'systemctl enable --now lockmaster-signer.socket'
x "timeout 10 runuser -u lockmaster -- /usr/lib/lockmaster/node/bin/node -e '$PING_JS' /run/lockmaster-sign/sign.sock" >/dev/null 2>&1 || true
signer_state=
for _ in $(seq 1 60); do
  signer_state=$(x 'systemctl show -p ActiveState --value lockmaster-signer.service' || true)
  [ "$signer_state" = failed ] && break
  sleep 1
done
expect "clé invalide : lockmaster-signer.service en échec" failed "$signer_state"
expect "clé invalide : sortie 78" 78 "$(x 'systemctl show -p ExecMainStatus --value lockmaster-signer.service')"
expect "clé invalide : aucun redémarrage automatique" 0 "$(x 'systemctl show -p NRestarts --value lockmaster-signer.service')"
sleep 15
expect "clé invalide : toujours en échec 15 s plus tard (pas de boucle)" failed \
  "$(x 'systemctl show -p ActiveState --value lockmaster-signer.service' || true)"
refuse "clé invalide : aucune base du signataire créée" x 'test -e /var/lib/lockmaster-signer/signer.db'
# Diagnostic (sans contrôle) : relances par le socket et motif de l'échec.
x 'systemctl status lockmaster-signer.socket lockmaster-signer.service --no-pager 2>&1 | grep -E "Active|Main PID|trigger"; journalctl -u lockmaster-signer.service --no-pager 2>&1 | grep -c "clé maîtresse invalide"' || true
x 'rm -f /etc/lockmaster-signer/master.key && systemctl stop lockmaster-signer.socket && systemctl reset-failed lockmaster-signer.service lockmaster-signer.socket' || true

x 'umask 077 && printf "mot-de-passe-de-test-solide\n" >/root/admin_password'
# Ordre d'ADR-0018 : socket du signataire activé avant init (son service démarre à la première connexion).
check "systemctl enable --now lockmaster-signer.socket" x 'systemctl enable --now lockmaster-signer.socket'
check "lockmaster init --non-interactive" x 'lockmaster init --non-interactive --admin-password-file /root/admin_password'
# Clé maîtresse du signataire (SEC-29) : root:root 0400, illisible pour le compte du signataire hors de son
# unité ; systemd la transmet (LoadCredential=) à `signer serve`, qui crée sa base au démarrage.
expect "clé du signataire root:root 0400" "root:root 400" "$(x 'stat -c "%U:%G %a" /etc/lockmaster-signer/master.key')"
refuse "lockmaster-signer ne lit pas sa clé hors de son unité" x 'runuser -u lockmaster-signer -- cat /etc/lockmaster-signer/master.key'
refuse "lockmaster ne lit pas la clé du signataire" x 'runuser -u lockmaster -- cat /etc/lockmaster-signer/master.key'
# Délai borné : si le service ne démarre pas, la connexion reste en attente dans la file du socket.
ping=$(x "timeout 60 runuser -u lockmaster -- /usr/lib/lockmaster/node/bin/node -e '$PING_JS' /run/lockmaster-sign/sign.sock" 2>&1 || true)
expect_match "ping du signataire depuis lockmaster (activation par socket, clé par credential)" '"ok":true' "$ping"
expect "lockmaster-signer.service actif" active "$(x 'systemctl is-active lockmaster-signer.service' || true)"
# Diagnostic (sans contrôle) : propriétaire et droits du credential vus depuis l'hôte (PrivateUsers=yes).
x 'ls -ln /run/credentials/lockmaster-signer.service/ 2>&1; journalctl -u lockmaster-signer.service --no-pager -n 20 2>&1' || true
check "systemctl start lockmaster" x 'systemctl start lockmaster'
healthz=
for _ in $(seq 1 30); do
  healthz=$(x 'curl -fsS localhost:8080/healthz' 2>/dev/null || true)
  [ "$healthz" = ok ] && break
  sleep 1
done
expect "/healthz" ok "$healthz"

# Séparation du signataire (ADR-0009). Témoin d'abord : les chemins existent (vus par root), sinon
# les refus ci-dessous ne prouveraient rien.
check "témoin : fichiers du signataire et clé présents" x 'test -d /var/lib/lockmaster-signer && test -f /etc/lockmaster-signer/signer.toml && test -f /etc/lockmaster/master.key && test -f /etc/lockmaster-signer/master.key'
refuse "lockmaster ne liste pas /var/lib/lockmaster-signer" x 'runuser -u lockmaster -- ls /var/lib/lockmaster-signer'
refuse "lockmaster ne lit pas la configuration du signataire" x 'runuser -u lockmaster -- cat /etc/lockmaster-signer/signer.toml'
refuse "lockmaster ne lit pas la clé maîtresse hors de son unité" x 'runuser -u lockmaster -- cat /etc/lockmaster/master.key'
ping=$(x "runuser -u nobody -- /usr/lib/lockmaster/node/bin/node -e '$PING_JS' /run/lockmaster-sign/sign.sock" 2>&1 || true)
expect_match "socket du signataire refusé à un autre compte" '^refusé E(ACCES|PERM)' "$ping"
expect "signataire sans réseau (unité)" "PrivateNetwork=yes RestrictAddressFamilies=AF_UNIX" \
  "$(x 'systemctl show -p PrivateNetwork -p RestrictAddressFamilies lockmaster-signer.service' | sort | tr '\n' ' ' | sed 's/ $//')"

# Unités : validité et exposition (systemd-analyze security, échelle 0-100 de --threshold).
check "systemd-analyze verify" x 'systemd-analyze verify /usr/lib/systemd/system/lockmaster.service /usr/lib/systemd/system/lockmaster-signer.socket /usr/lib/systemd/system/lockmaster-signer.service'
check "exposition du signataire <= 1,0" x 'systemd-analyze security --threshold=10 lockmaster-signer.service'
check "exposition de l'application <= 2,0" x 'systemd-analyze security --threshold=20 lockmaster.service'
# Témoin : le seuil s'exprime bien sur 100 (sinon les deux contrôles précédents passeraient à vide).
refuse "témoin : application refusée sous un seuil de 0,5" x 'systemd-analyze security --threshold=5 lockmaster.service'
x 'systemd-analyze security lockmaster-signer.service lockmaster.service 2>/dev/null | tail -3' || true

finish
