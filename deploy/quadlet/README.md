# Quadlets Podman rootless : deux comptes de service (ADR-0009)

L'application et le service de signature tournent sous **deux comptes Linux distincts**, chacun avec
son Podman rootless. Ils ne partagent qu'un dossier hôte contenant le socket de signature.

```
compte lockmaster          : lockmaster.container, clamav.container, clamav-update.container, repo.container, lockmaster.network, clamav-update.network, *.volume
compte lockmaster-signer   : lockmaster-signer.container, lockmaster-signer-keys.volume
partagé               : /run/lockmaster-sign/sign.sock (groupe hôte lockmaster-sign)
```

Toutes les commandes se lancent depuis la racine du dépôt de code.

## Préparation de l'hôte (root, une fois)

```bash
# Comptes et groupe : mêmes définitions que les paquets (packaging/sysusers/lockmaster.conf)
systemd-sysusers ./packaging/sysusers/lockmaster.conf
# Plages subuid/subgid (non créées pour les comptes système) : choisir des plages libres
usermod --add-subuids 200000-265535 --add-subgids 200000-265535 lockmaster
usermod --add-subuids 300000-365535 --add-subgids 300000-365535 lockmaster-signer
# Les services démarrent sans session ouverte
loginctl enable-linger lockmaster lockmaster-signer
# Dossier personnel du compte lockmaster (sysusers ne le crée pas) : root ne le crée que s'il n'existe pas encore
[ -e /var/lib/lockmaster ] || install -d -m 0750 -o lockmaster -g lockmaster /var/lib/lockmaster
# Dossier du socket (2750 lockmaster-signer:lockmaster-sign, setgid), recréé à chaque démarrage
install -m 0644 ./packaging/tmpfiles/lockmaster.conf /etc/tmpfiles.d/lockmaster.conf
systemd-tmpfiles --create /etc/tmpfiles.d/lockmaster.conf
# SELinux (RHEL/Fedora) : le dossier partagé doit être accessible aux conteneurs
semanage fcontext -a -t container_file_t '/run/lockmaster-sign(/.*)?' && restorecon -Rv /run/lockmaster-sign
```

Vérifier que le runtime est **crun** pour le compte `lockmaster` (requis par `--group-add keep-groups`) :
`sudo -u lockmaster podman info --format '{{.Host.OCIRuntime.Name}}'`.

## Installation des quadlets

Tout ce qui est écrit dans le dossier d'un compte de service est écrit **par ce compte** (`sudo -u`), jamais par root :
un lien posé d'avance par le compte dans `~/.config/containers/systemd/` serait suivi par root et lui ferait écraser
un fichier de l'hôte. Les fichiers sont lus par l'administrateur et transmis au compte par un tube (`tar` ou `cat`),
extraits ou écrits sous le compte. Avant de lancer ce bloc, préparer dans le dossier courant `lockmaster.toml` (copie
adaptée de `deploy/lockmaster.example.toml`), `repo.crt` et `repo.key` (certificat du serveur de dépôt) ; `repo.key`
est créé en 0600 (`umask 077`) et supprimé une fois déposé.

```bash
# Signataire
sudo -u lockmaster-signer mkdir -p ~lockmaster-signer/.config/containers/systemd
tar -C deploy/quadlet/lockmaster-signer -cf - . | sudo -u lockmaster-signer tar -C ~lockmaster-signer/.config/containers/systemd --no-same-owner --no-same-permissions -xf -
# Clé maîtresse du signataire : secret Podman du compte lockmaster-signer UNIQUEMENT
sudo -u lockmaster-signer sh -c 'podman run --rm --network none ghcr.io/tiotbenjy/lockmaster:1 keys gen-master | podman secret create lockmaster-signer-master-key -'

# Application
sudo -u lockmaster mkdir -p ~lockmaster/.config/containers/systemd
tar -C deploy/quadlet/lockmaster -cf - . | sudo -u lockmaster tar -C ~lockmaster/.config/containers/systemd --no-same-owner --no-same-permissions -xf -
tar -C deploy/clamav -cf - clamd.conf freshclam.conf | sudo -u lockmaster tar -C ~lockmaster/.config/containers/systemd --no-same-owner --no-same-permissions -xf -
# Fichiers montés par les quadlets : configuration (0600), configuration nginx et certificat (0640, lus par nginx
# par le groupe projeté), clé TLS écrite d'emblée en 0600 puis remise à nginx (voir plus bas)
sudo -u lockmaster sh -c 'umask 077 && cat > ~lockmaster/lockmaster.toml' < lockmaster.toml
sudo -u lockmaster mkdir -p -m 0750 ~lockmaster/nginx/tls
sudo -u lockmaster sh -c 'umask 027 && cat > ~lockmaster/nginx/lockmaster-repo.container.conf' < deploy/nginx/lockmaster-repo.container.conf
sudo -u lockmaster sh -c 'umask 027 && cat > ~lockmaster/nginx/tls/repo.crt' < repo.crt
sudo -u lockmaster sh -c 'umask 077 && cat > ~lockmaster/nginx/tls/repo.key' < repo.key
sudo -u lockmaster sh -c 'podman run --rm --network none ghcr.io/tiotbenjy/lockmaster:1 keys gen-master | podman secret create lockmaster-master-key -'

# Initialisation (signataire d'abord), puis démarrage
sudo -u lockmaster-signer podman run --rm --network none --userns keep-id:uid=10002,gid=10100 \
  -v lockmaster-signer-keys:/var/lib/lockmaster-signer --secret lockmaster-signer-master-key,type=mount,target=/run/secrets/master_key,uid=10002,gid=10100,mode=0400 \
  -e LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE=/run/secrets/master_key \
  ghcr.io/tiotbenjy/lockmaster:1 signer init
sudo -u lockmaster-signer XDG_RUNTIME_DIR=/run/user/$(id -u lockmaster-signer) systemctl --user daemon-reload
sudo -u lockmaster-signer XDG_RUNTIME_DIR=/run/user/$(id -u lockmaster-signer) systemctl --user start lockmaster-signer
sudo -u lockmaster XDG_RUNTIME_DIR=/run/user/$(id -u lockmaster) systemctl --user daemon-reload
# Initialisation de l'application : le mot de passe admin passe par un secret Podman temporaire,
# monté dans ce seul conteneur jetable (jamais dans lockmaster.container), puis supprimé. Le signataire
# (démarré ci-dessus) génère la clé d'audit : socket monté et groupe lockmaster-sign conservé.
sudo -u lockmaster bash -c 'read -rs -p "Mot de passe admin : " p && printf "%s\n" "$p" | podman secret create lockmaster-admin-password -'
sudo -u lockmaster podman run --rm --network none --userns keep-id:uid=10001,gid=10101 --group-add keep-groups \
  -v lockmaster-data:/var/lib/lockmaster -v ~lockmaster/lockmaster.toml:/etc/lockmaster/lockmaster.toml:ro,z \
  -v /run/lockmaster-sign:/run/lockmaster-sign -e LOCKMASTER__SIGNER__SOCKET=/run/lockmaster-sign/sign.sock \
  --secret lockmaster-master-key,type=mount,target=/run/secrets/master_key,uid=10001,gid=10101,mode=0400 \
  --secret lockmaster-admin-password,type=mount,target=/run/secrets/admin_password,uid=10001,gid=10101,mode=0400 \
  -e LOCKMASTER__SECURITY__MASTER_KEY_FILE=/run/secrets/master_key \
  ghcr.io/tiotbenjy/lockmaster:1 init --non-interactive --admin-password-file /run/secrets/admin_password
sudo -u lockmaster podman secret rm lockmaster-admin-password
sudo -u lockmaster XDG_RUNTIME_DIR=/run/user/$(id -u lockmaster) systemctl --user start lockmaster clamav repo   # clamav lance clamav-update avant lui
```

## Proxy d'administration (recommandé)

En rootless, un port publié par Podman masque l'adresse des clients : l'application les verrait tous sous la même
(`docs/08-exploitation.md` §4). Le proxy de `deploy/proxy/quadlet/` reçoit au contraire un socket ouvert par
systemd, ce qui conserve l'adresse réelle. Il ne partage avec l'application que le réseau interne
`lockmaster-admin`, sans route vers l'extérieur ; un complément (`lockmaster.container.d/`) y raccorde
l'application (essayé avec Podman 5.8 ; les compléments demandent un Podman récent). Préparer dans le dossier courant `admin.crt` et `admin.key` (certificat
de l'interface), et dans `lockmaster.toml` : `trusted_proxies = ["10.213.78.250"]`, `public_url` avec le port 9443.

```bash
sudo -u lockmaster mkdir -p ~lockmaster/.config/containers/systemd/lockmaster.container.d
for unit in lockmaster-proxy.container lockmaster-admin.network lockmaster.container.d/admin-network.conf; do
  sudo -u lockmaster sh -c "cat > ~lockmaster/.config/containers/systemd/$unit" < "deploy/proxy/quadlet/$unit"
done
sudo -u lockmaster mkdir -p ~lockmaster/.config/systemd/user ~lockmaster/nginx/admin-tls
sudo -u lockmaster sh -c 'cat > ~lockmaster/.config/systemd/user/lockmaster-proxy.socket' < deploy/proxy/quadlet/lockmaster-proxy.socket
sudo -u lockmaster sh -c 'umask 022 && cat > ~lockmaster/nginx/admin-main.conf' < deploy/proxy/nginx-main.conf
sudo -u lockmaster sh -c 'umask 022 && cat > ~lockmaster/nginx/admin.conf.template' < deploy/proxy/nginx-container.conf.template
sudo -u lockmaster sh -c 'umask 022 && cat > ~lockmaster/nginx/admin-tls/admin.crt' < admin.crt
sudo -u lockmaster sh -c 'umask 077 && cat > ~lockmaster/nginx/admin-tls/admin.key' < admin.key
sudo -u lockmaster podman unshare sh -c 'chmod 0400 ~lockmaster/nginx/admin-tls/admin.key && chown 101 ~lockmaster/nginx/admin-tls/admin.key'
sudo -u lockmaster sh -c 'umask 077 && cat > ~lockmaster/lockmaster.toml' < lockmaster.toml
# Image tirée d'avance : la première connexion n'attend pas son téléchargement.
sudo -u lockmaster podman pull "$(sed -n 's/^Image=//p' deploy/proxy/quadlet/lockmaster-proxy.container)"
sudo -u lockmaster XDG_RUNTIME_DIR=/run/user/$(id -u lockmaster) systemctl --user daemon-reload
sudo -u lockmaster XDG_RUNTIME_DIR=/run/user/$(id -u lockmaster) systemctl --user restart lockmaster
sudo -u lockmaster XDG_RUNTIME_DIR=/run/user/$(id -u lockmaster) systemctl --user enable --now lockmaster-proxy.socket
```

Ouvrir le port 9443 au pare-feu pour les postes d'administration, puis vérifier (`docs/08-exploitation.md` §4).
Le proxy écoute sur 9443 : pour un autre port, changer ensemble les `ListenStream=` du socket et les `listen` du
modèle nginx.

Les connexions inachevées se bornent au pare-feu (`deploy/proxy/lockmaster-admin.nft`, `docs/08-exploitation.md` §4).

## Ce que chaque compte peut faire

| | compte `lockmaster` | compte `lockmaster-signer` |
|---|---|---|
| Réseau | oui (admin, amont, cibles) | **aucun** (`Network=none`) |
| Clés de signature privées | **non** | oui (volume + secret propres) |
| Socket `/run/lockmaster-sign/sign.sock` | se connecte (groupe `lockmaster-sign`) | l'écoute |
| Évasion de son conteneur | donne le compte hôte `lockmaster` (application seulement : clamd, freshclam et nginx tournent sous des subuid), qui ne peut pas lire les fichiers ni le stockage Podman de `lockmaster-signer` | - |

Certificat du serveur de dépôt : `%h/nginx/tls/repo.key` est lu par nginx, qui n'est pas le compte hôte (subuid).
Comme pour les quadlets, ces commandes tournent sous le compte, jamais en root (root suivrait un lien posé dans le
dossier du compte). De préférence, donner la clé au seul UID de nginx, en **0400** ; `chmod` et `chown` passent tous
deux dans `unshare` : hors de l'espace de noms, le compte n'est plus propriétaire de la clé après le `chown` :
`sudo -u lockmaster podman unshare sh -c 'chmod 0400 ~lockmaster/nginx/tls/repo.key && chown 102 ~lockmaster/nginx/tls/repo.key'`
(UID 101 du conteneur). À défaut, 0640 au groupe `lockmaster` (nginx la lit par le groupe projeté) :
`sudo -u lockmaster sh -c 'chgrp lockmaster ~lockmaster/nginx/tls/repo.key && chmod 0640 ~lockmaster/nginx/tls/repo.key'` ; ce groupe
est aussi projeté à clamd, qui pourrait donc la lire après une évasion. Jamais `chmod 0644` : la clé serait lisible par tous les
comptes de l'hôte. Au renouvellement du certificat, refaire le dépôt de la clé puis la remise à nginx : `cat >` garde
le mode d'un fichier existant, et le compte ne peut plus réécrire une clé déjà remise à l'UID de nginx (refus, sans
élévation) ; la remplacer par un nouveau fichier (`podman unshare rm` de l'ancienne, puis les deux commandes).

Le port 443 n'est pas accessible à un compte non privilégié : `repo.container` publie 8443/8081
(8080 est pris par l'application sur 127.0.0.1) ;
rediriger 443 -> 8443 au pare-feu, ou abaisser `net.ipv4.ip_unprivileged_port_start`.
