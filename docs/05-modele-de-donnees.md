# 05 : Modèle de données (SQLite)

Conventions : voir ADR-0002. Identifiants `TEXT` = ULID (triables, générés par `src/domain/id.ts`).
Horodatages `INTEGER` ms UTC. Ce schéma est la cible de la migration `0001_init.sql` ;
les jalons suivants ajoutent des migrations, ils ne modifient jamais `0001`.

`package_version.metadata` contient les champs de contrôle du paquet (deb), ou `{ control, index }`
quand le format a des données d'index (rpm : relations, changelogs, tailles... `docs/03` §3.3 ; apk : identifiant
`C:`, `docs/03` §4.1). Écriture et relecture validée : `src/infra/db/repos/package-metadata.ts` ; une valeur de contrôle
y est bornée à 64 Kio pour un rpm, à 1 Mio sinon (clés répétées d'un apk réunies). L'admission d'un rpm ou d'un apk
dans un canal relit cette colonne (`findPackageDescription`) pour refuser un paquet que le signataire refuserait
(`docs/04` §2.2) ; pour un rpm, le contrôle dépend de `repository.sign_mode`.

## Vue d'ensemble

```mermaid
erDiagram
  repository ||--o{ channel : a
  repository ||--o{ repo_arch : supporte
  artifact ||--o{ package_version : "contenu de"
  package_version ||--o{ channel_entry : "publié dans"
  channel ||--o{ channel_entry : contient
  package_version ||--o{ scan_run : "scanné par"
  scan_run ||--o{ finding : produit
  package_version ||--o{ decision : "décidé par"
  channel ||--o{ generation : publie
  generation ||--o{ snapshot : "épinglée par"
  account }o--o{ local_group : membre
  account }o--o{ directory_group : "membre (cache)"
  local_group ||--o{ group_role : porte
  directory_group ||--o{ group_role : porte
  upstream_source ||--o{ upstream_package : indexe
  job ||--o{ job_event : émet
```

## Tables

```sql
-- ─── Stockage ────────────────────────────────────────────────────────────
CREATE TABLE artifact (            -- un fichier binaire unique (blob)
  sha256      TEXT PRIMARY KEY CHECK (length(sha256) = 64),
  sha512      TEXT NOT NULL,
  sha1        TEXT NOT NULL,
  md5         TEXT NOT NULL,
  size        INTEGER NOT NULL CHECK (size > 0),
  format      TEXT NOT NULL CHECK (format IN ('deb','rpm','apk')),
  created_at  INTEGER NOT NULL,
  derived_from TEXT REFERENCES artifact(sha256)   -- paquet re-signé -> original
);

-- ─── Dépôts ──────────────────────────────────────────────────────────────
CREATE TABLE repository (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64 AND name GLOB '[a-z0-9]*' AND name NOT GLOB '*[^a-z0-9.-]*' AND name NOT LIKE '%..%'),
  format      TEXT NOT NULL CHECK (format IN ('deb','rpm','apk')),
  distro      TEXT NOT NULL,          -- identifiant SBOM : debian-12, rocky-9, alpine-3.20
  codename    TEXT,                   -- APT : bookworm
  components  TEXT NOT NULL DEFAULT '["main"]' CHECK (json_valid(components)),
  sign_mode   TEXT NOT NULL DEFAULT 'resign' CHECK (sign_mode IN ('preserve','resign')),  -- toujours preserve pour apk (ADR-0017 ; CHECK ajouté par 0005)
  signing_key_id TEXT REFERENCES signing_key(id),
  require_auth INTEGER NOT NULL DEFAULT 1 CHECK (require_auth IN (0,1)),   -- privé par défaut
  allowed_names TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(allowed_names)), -- motifs glob des noms que ce dépôt possède (SEC-02) ; [] = aucun upload accepté avant configuration
  origin_label TEXT NOT NULL,             -- Origin/Label uniques publiés dans Release, pour l'épinglage client (SEC-05)
  policy_id   TEXT REFERENCES policy(id),   -- NULL = politique globale
  created_at  INTEGER NOT NULL
);
CREATE TABLE repo_arch (repo_id TEXT NOT NULL REFERENCES repository(id) ON DELETE CASCADE,
                        arch TEXT NOT NULL, PRIMARY KEY (repo_id, arch));
CREATE TABLE channel (             -- testing, stable...
  id          TEXT PRIMARY KEY,
  repo_id     TEXT NOT NULL REFERENCES repository(id) ON DELETE CASCADE,
  name        TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 32 AND name GLOB '[a-z0-9]*' AND name NOT GLOB '*[^a-z0-9-]*'),
  promote_from TEXT REFERENCES channel(id),       -- canal source autorisé pour la promotion
  approval_required INTEGER NOT NULL DEFAULT 0,
  retain_versions INTEGER NOT NULL DEFAULT 5,     -- versions conservées par (nom, arch)
  current_generation INTEGER,
  UNIQUE (repo_id, name)
);

-- ─── Paquets ─────────────────────────────────────────────────────────────
CREATE TABLE package_version (     -- une version d'un paquet dans un dépôt
  id          TEXT PRIMARY KEY,
  repo_id     TEXT NOT NULL REFERENCES repository(id) ON DELETE RESTRICT,
  artifact    TEXT NOT NULL REFERENCES artifact(sha256),
  name        TEXT NOT NULL,
  version     TEXT NOT NULL,
  arch        TEXT NOT NULL,
  source_name TEXT, source_version TEXT,
  metadata    TEXT NOT NULL CHECK (json_valid(metadata)),  -- champs de contrôle nécessaires à la publication
  files       TEXT CHECK (files IS NULL OR json_valid(files)),  -- RPM filelists
  state       TEXT NOT NULL CHECK (state IN
              ('received','validating','scanning','pending_review','approved','rejected','error','deleted')),
  origin      TEXT NOT NULL CHECK (origin IN ('upload','import','mirror')),
  upstream_source_id TEXT REFERENCES upstream_source(id),
  uploaded_by TEXT REFERENCES account(id),
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  UNIQUE (repo_id, name, version, arch)
);
CREATE INDEX package_version_state ON package_version(state);
CREATE INDEX package_version_name  ON package_version(repo_id, name);
CREATE TABLE package_relation (   -- dépendances normalisées (pour la résolution et l'affichage)
  package_id TEXT NOT NULL REFERENCES package_version(id) ON DELETE CASCADE,
  kind  TEXT NOT NULL CHECK (kind IN ('depends','pre_depends','recommends','provides','conflicts','obsoletes','replaces','breaks')),
  alt_group INTEGER NOT NULL,      -- alternatives « a | b » partagent le même groupe
  name  TEXT NOT NULL, op TEXT, version TEXT
);
CREATE TABLE channel_entry (       -- présence d'une version dans un canal
  channel_id TEXT NOT NULL REFERENCES channel(id) ON DELETE CASCADE,
  package_id TEXT NOT NULL REFERENCES package_version(id),
  added_at   INTEGER NOT NULL,
  added_by   TEXT,
  PRIMARY KEY (channel_id, package_id)
);

-- ─── Scans et décisions ─────────────────────────────────────────────────
CREATE TABLE scan_run (
  id          TEXT PRIMARY KEY,
  package_id  TEXT NOT NULL REFERENCES package_version(id) ON DELETE CASCADE,
  scanner     TEXT NOT NULL CHECK (scanner IN ('format','clamav','grype','policy')),
  scanner_version TEXT, db_version TEXT,
  status      TEXT NOT NULL CHECK (status IN ('running','pass','fail','error','timeout')),
  summary     TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(summary)),
  started_at  INTEGER NOT NULL, finished_at INTEGER
);
CREATE TABLE finding (
  id          INTEGER PRIMARY KEY,
  scan_run_id TEXT NOT NULL REFERENCES scan_run(id) ON DELETE CASCADE,
  package_id  TEXT NOT NULL REFERENCES package_version(id) ON DELETE CASCADE,
  vuln_id     TEXT NOT NULL,          -- CVE-..., GHSA-..., ALSA-..., ou signature ClamAV
  severity    TEXT NOT NULL CHECK (severity IN ('unknown','negligible','low','medium','high','critical')),
  cvss        REAL, epss REAL, epss_percentile REAL,
  in_kev      INTEGER NOT NULL DEFAULT 0,
  fix_state   TEXT, fix_versions TEXT,
  first_seen  INTEGER NOT NULL
);
CREATE INDEX finding_pkg ON finding(package_id);
CREATE INDEX finding_vuln ON finding(vuln_id);
CREATE TABLE decision (            -- décisions de politique ET humaines, append-only
  id          TEXT PRIMARY KEY,
  package_id  TEXT NOT NULL REFERENCES package_version(id) ON DELETE CASCADE,
  verdict     TEXT NOT NULL CHECK (verdict IN ('allow','warn','review','block')),
  source      TEXT NOT NULL CHECK (source IN ('policy','human')),
  rule_id     TEXT,                   -- règle de politique déclenchante
  actor       TEXT,                   -- user id si humain
  reason      TEXT NOT NULL,          -- justification obligatoire pour une décision humaine
  created_at  INTEGER NOT NULL
);
-- Principe des 4 yeux sur les décisions humaines « allow » (levée de blocage, revue).
-- Désactivable uniquement par le réglage audité review.allow_self_approval (instance mono-utilisateur).
CREATE TRIGGER decision_four_eyes BEFORE INSERT ON decision
  WHEN NEW.source = 'human' AND NEW.verdict IN ('allow','warn')
   AND NEW.actor = (SELECT uploaded_by FROM package_version WHERE id = NEW.package_id)
   AND (SELECT value FROM setting WHERE key = 'review.allow_self_approval') IS NOT '1'
  BEGIN SELECT RAISE(ABORT, 'four-eyes: uploader cannot approve own package'); END;
CREATE TRIGGER decision_append_only_u BEFORE UPDATE ON decision BEGIN SELECT RAISE(ABORT, 'decision is append-only'); END;
CREATE TRIGGER decision_human_reason BEFORE INSERT ON decision
  WHEN NEW.source = 'human' AND (NEW.actor IS NULL OR length(trim(NEW.reason)) < 20)
  BEGIN SELECT RAISE(ABORT, 'human decision requires actor and reason (>= 20 chars)'); END;
CREATE TABLE waiver (              -- exception motivée et datée sur une vulnérabilité
  id          TEXT PRIMARY KEY,
  vuln_id     TEXT NOT NULL,
  package_name TEXT,                  -- NULL = toutes
  repo_id     TEXT REFERENCES repository(id),
  reason      TEXT NOT NULL,
  created_by  TEXT NOT NULL REFERENCES account(id),
  expires_at  INTEGER NOT NULL,       -- obligatoire : pas d'exception éternelle
  revoked_at  INTEGER
);
CREATE TABLE policy (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  document    TEXT NOT NULL CHECK (json_valid(document)),  -- validé par zod (docs/04)
  version     INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL, updated_by TEXT
);

-- ─── Flux de sécurité ───────────────────────────────────────────────────
CREATE TABLE kev (cve_id TEXT PRIMARY KEY, date_added TEXT, due_date TEXT, ransomware INTEGER);
CREATE TABLE epss (cve_id TEXT PRIMARY KEY, score REAL NOT NULL, percentile REAL NOT NULL);
CREATE TABLE feed_state (name TEXT PRIMARY KEY, version TEXT, fetched_at INTEGER, sha256 TEXT);
-- name : kev, epss, grype (base Grype : version '<schéma> <date de construction>', plancher de l'anti-retour)

-- ─── Publication ────────────────────────────────────────────────────────
CREATE TABLE generation (
  channel_id  TEXT NOT NULL REFERENCES channel(id) ON DELETE CASCADE,
  number      INTEGER NOT NULL,
  created_at  INTEGER NOT NULL,
  key_fingerprint TEXT NOT NULL,
  package_count INTEGER NOT NULL,
  manifest_sha256 TEXT NOT NULL,      -- hash de la liste triée des sha256 publiés
  state       TEXT NOT NULL DEFAULT 'built' CHECK (state IN ('built','active','retained','purged')),
  PRIMARY KEY (channel_id, number)
);
CREATE TABLE generation_entry (    -- fichiers de paquets d'une génération : chemin public -> blob
                                   -- (envoi vers les cibles, non-écrasement, ramassage)
  channel_id TEXT NOT NULL, number INTEGER NOT NULL,
  path       TEXT NOT NULL,           -- relatif à public/ : apt/debian-bookworm/pool/main/o/openssl/openssl_3.0.11-1_amd64.deb
  artifact   TEXT NOT NULL REFERENCES artifact(sha256),
  PRIMARY KEY (channel_id, number, path),
  FOREIGN KEY (channel_id, number) REFERENCES generation(channel_id, number) ON DELETE CASCADE
);
CREATE TABLE snapshot (
  id TEXT PRIMARY KEY, channel_id TEXT NOT NULL, number INTEGER NOT NULL,
  name TEXT NOT NULL, created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  UNIQUE (channel_id, name)
);
-- État de chaque génération sur chaque cible de publication ([[publish.targets]] de lockmaster.toml,
-- identifiées par leur nom ; une cible retirée de la config garde son historique).
CREATE TABLE target_generation (
  target      TEXT NOT NULL,
  channel_id  TEXT NOT NULL,
  number      INTEGER NOT NULL,
  state       TEXT NOT NULL CHECK (state IN ('pushing','active','superseded','removed','failed')),
  pushed_at   INTEGER, activated_at INTEGER, verified_at INTEGER,
  error       TEXT,
  PRIMARY KEY (target, channel_id, number),
  FOREIGN KEY (channel_id, number) REFERENCES generation(channel_id, number) ON DELETE CASCADE
);
CREATE INDEX target_generation_active ON target_generation(target, channel_id) WHERE state = 'active';
CREATE TABLE target_file (          -- fichiers de paquets présents sur chaque cible (non-écrasement, ramassage)
  target   TEXT NOT NULL,
  path     TEXT NOT NULL,           -- chemin relatif à public/
  artifact TEXT NOT NULL REFERENCES artifact(sha256),
  pushed_at INTEGER NOT NULL,
  PRIMARY KEY (target, path)
);
CREATE TABLE signing_key (
  id          TEXT PRIMARY KEY,
  kind        TEXT NOT NULL CHECK (kind IN ('openpgp','apk-rsa')),
  purpose     TEXT NOT NULL DEFAULT 'repo' CHECK (purpose IN ('repo','audit')),  -- clé d'audit distincte (SEC-06, SEC-21)
  repo_id     TEXT REFERENCES repository(id),     -- clé par dépôt par défaut (SEC-05) ; NULL pour la clé d'audit
  fingerprint TEXT NOT NULL UNIQUE,
  public_key  TEXT NOT NULL,
  -- Aucune clé privée ici : elles n'existent que dans la base du signataire (ADR-0009, ci-dessous).
  state       TEXT NOT NULL CHECK (state IN ('active','rotating_in','rotating_out','retired')),
  created_at  INTEGER NOT NULL, expires_at INTEGER
);
CREATE TABLE promotion_request (
  id TEXT PRIMARY KEY, package_id TEXT NOT NULL REFERENCES package_version(id),
  from_channel TEXT NOT NULL REFERENCES channel(id), to_channel TEXT NOT NULL REFERENCES channel(id),
  requested_by TEXT NOT NULL, requested_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending','approved','rejected','cancelled')),
  decided_by TEXT, decided_at INTEGER, reason TEXT,
  CHECK (decided_by IS NULL OR decided_by <> requested_by)   -- principe des 4 yeux
);

-- ─── Amont ──────────────────────────────────────────────────────────────
CREATE TABLE upstream_source (
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
  format TEXT NOT NULL, base_url TEXT NOT NULL CHECK (base_url LIKE 'https://%' OR base_url LIKE 'http://%'),
  suites TEXT NOT NULL CHECK (json_valid(suites)),     -- APT : suites+components ; RPM : chemins repodata ; APK : branches/repos
  archs  TEXT NOT NULL CHECK (json_valid(archs)),
  trusted_keys TEXT NOT NULL,          -- clés publiques armurées / .rsa.pub : OBLIGATOIRE
  target_repo_id TEXT NOT NULL REFERENCES repository(id),
  mirror_filter TEXT CHECK (mirror_filter IS NULL OR json_valid(mirror_filter)),
  mirror_schedule TEXT,                -- cron, NULL = pas de miroir
  index_etag TEXT, index_sha256 TEXT, index_fetched_at INTEGER,
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE upstream_package (     -- index amont mis en cache (recherche + résolution)
  source_id TEXT NOT NULL REFERENCES upstream_source(id) ON DELETE CASCADE,
  name TEXT NOT NULL, version TEXT NOT NULL, arch TEXT NOT NULL,
  location TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
  relations TEXT NOT NULL CHECK (json_valid(relations)),
  summary TEXT,
  PRIMARY KEY (source_id, name, version, arch)
);
CREATE VIRTUAL TABLE upstream_package_fts USING fts5(name, summary, content='upstream_package');

-- ─── Identités et accès ─────────────────────────────────────────────────
CREATE TABLE account (
  id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
  password_hash TEXT,                  -- comptes locaux uniquement ; jamais d'empreinte de mot de passe AD
  auth_source TEXT NOT NULL CHECK (auth_source IN ('local','directory')),
  -- Identité d'annuaire (ADR-0010) : connecteur déclaré dans lockmaster.toml + identifiant stable
  -- (OIDC : sub de l'émetteur du connecteur ; LDAP/AD : objectGUID). Jamais de liaison par e-mail.
  directory_connector TEXT, directory_subject TEXT,
  totp_secret_enc BLOB, totp_enabled INTEGER NOT NULL DEFAULT 0, totp_last_step INTEGER,
  failed_logins INTEGER NOT NULL DEFAULT 0, locked_until INTEGER,
  disabled INTEGER NOT NULL DEFAULT 0,  -- désactivation LOCALE : prioritaire sur l'annuaire
  created_at INTEGER NOT NULL, last_login_at INTEGER,
  directory_synced_at INTEGER,          -- dernière synchronisation réussie des appartenances (max_staleness)
  elevated_at INTEGER,                  -- dernière élévation de rôle : pas de décision de revue pendant 24 h (SEC-08)
  UNIQUE (directory_connector, directory_subject),
  CHECK ((auth_source = 'directory') = (directory_connector IS NOT NULL AND directory_subject IS NOT NULL)),
  CHECK (auth_source = 'directory' OR password_hash IS NOT NULL)
);
CREATE TABLE recovery_code (user_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL, used_at INTEGER, PRIMARY KEY (user_id, code_hash));
-- ─── Groupes et rôles (ADR-0010) : les rôles ne s'attribuent qu'à des groupes ───────────
CREATE TABLE local_group (
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  break_glass INTEGER NOT NULL DEFAULT 0 CHECK (break_glass IN (0,1)),  -- groupe de secours (admins-secours)
  created_at INTEGER NOT NULL
);
CREATE TABLE local_group_member (
  group_id TEXT NOT NULL REFERENCES local_group(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  added_by TEXT NOT NULL, added_at INTEGER NOT NULL,
  PRIMARY KEY (group_id, account_id)
);
CREATE TABLE directory_group (        -- groupe AD/IdP connu de l'application (pour le mapping)
  id TEXT PRIMARY KEY,
  connector TEXT NOT NULL,              -- nom du connecteur (lockmaster.toml)
  external_id TEXT NOT NULL,            -- LDAP/AD : objectGUID du groupe ; OIDC : valeur du claim
  display_name TEXT NOT NULL,           -- DN ou nom lisible, informatif seulement
  UNIQUE (connector, external_id)
);
CREATE TABLE account_directory_group (  -- appartenances en cache, datées (continuité si l'AD tombe)
  account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  directory_group_id TEXT NOT NULL REFERENCES directory_group(id) ON DELETE CASCADE,
  synced_at INTEGER NOT NULL,
  PRIMARY KEY (account_id, directory_group_id)
);
CREATE TABLE group_role (
  id TEXT PRIMARY KEY,
  group_kind TEXT NOT NULL CHECK (group_kind IN ('local','directory')),
  local_group_id TEXT REFERENCES local_group(id) ON DELETE CASCADE,
  directory_group_id TEXT REFERENCES directory_group(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('admin','maintainer','uploader','auditor','reader')),
  repo_id TEXT REFERENCES repository(id) ON DELETE CASCADE,   -- NULL = rôle global
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  CHECK ((group_kind = 'local') = (local_group_id IS NOT NULL AND directory_group_id IS NULL)),
  CHECK ((group_kind = 'directory') = (directory_group_id IS NOT NULL AND local_group_id IS NULL)),
  CHECK (repo_id IS NULL OR role IN ('maintainer','uploader','reader')),  -- auditor et admin : globaux uniquement
  UNIQUE (group_kind, local_group_id, directory_group_id, role, repo_id)
);
CREATE TABLE session (
  id_hash TEXT PRIMARY KEY,            -- SHA-256 de l'identifiant de session
  user_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  csrf_token TEXT NOT NULL,            -- SHA-256 du jeton CSRF, lui-même dérivé de l'identifiant
  mfa_passed INTEGER NOT NULL DEFAULT 0,
  mfa_method TEXT CHECK (mfa_method IN ('totp','recovery','idp')),  -- origine de la MFA (ADR-0010 §5)
  created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  ip TEXT, user_agent TEXT,
  CHECK (mfa_passed = 0 OR mfa_method IS NOT NULL)
);
CREATE TABLE api_token (
  id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, prefix TEXT NOT NULL,
  name TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  scopes TEXT NOT NULL CHECK (json_valid(scopes)),   -- ex. ["pkg:upload:debian-bookworm"]
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, last_used_at INTEGER, revoked_at INTEGER
);
CREATE TABLE repo_credential (      -- identifiants « lecture seule » pour clients apt/dnf/apk
  id TEXT PRIMARY KEY, repo_id TEXT NOT NULL REFERENCES repository(id) ON DELETE CASCADE,
  username TEXT NOT NULL,
  secret_hash TEXT NOT NULL,           -- chaîne crypt SHA-512 « $6$... » recopiée telle quelle dans le htpasswd
                                       -- (secret aléatoire 32 o : $6$ suffit ; jamais le secret en clair)
  label TEXT,
  purpose TEXT NOT NULL DEFAULT 'client' CHECK (purpose IN ('client','verify')),  -- 'verify' : vérification HTTP par l'app
  secret_enc BLOB,                     -- seulement pour 'verify' : secret chiffré (seal) utilisé par l'app
  created_at INTEGER NOT NULL, expires_at INTEGER, revoked_at INTEGER, UNIQUE (repo_id, username),
  CHECK ((purpose = 'verify') = (secret_enc IS NOT NULL))
);
CREATE TABLE password_reset (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL, used_at INTEGER);

-- ─── Audit ──────────────────────────────────────────────────────────────
CREATE TABLE audit_event (
  seq        INTEGER PRIMARY KEY,      -- monotone
  at         INTEGER NOT NULL,
  actor      TEXT NOT NULL,            -- user id, 'token:<id>', 'system'
  ip         TEXT,
  action     TEXT NOT NULL,            -- package.upload, decision.human, key.rotate...
  target     TEXT,
  details    TEXT NOT NULL CHECK (json_valid(details)),
  prev_hash  TEXT NOT NULL,
  hash       TEXT NOT NULL             -- SHA-256(prev_hash ‖ JSON canonique de l'événement)
);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_event BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_event
  WHEN (SELECT value FROM setting WHERE key = 'audit.purge_in_progress') IS NOT '1'
  BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
-- Les clés `audit.*` sont réservées (SEC-21) : putSetting (et donc PATCH /settings) les refuse
-- (SETTING_RESERVED) ; seule la fonction interne de purge (M9) écrira audit.purge_in_progress.
CREATE TABLE audit_checkpoint (seq INTEGER PRIMARY KEY, hash TEXT NOT NULL, signature TEXT NOT NULL, at INTEGER NOT NULL);

-- ─── Jobs, réglages, notifications, statistiques ───────────────────────
CREATE TABLE job (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL CHECK (json_valid(payload)),
  state TEXT NOT NULL CHECK (state IN ('queued','running','succeeded','failed','cancelled')),
  attempts INTEGER NOT NULL DEFAULT 0, run_after INTEGER NOT NULL,
  started_at INTEGER, finished_at INTEGER, error TEXT, created_by TEXT,
  dedupe_key TEXT UNIQUE                -- évite deux jobs identiques en file
);
CREATE TABLE job_event (job_id TEXT NOT NULL REFERENCES job(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL, at INTEGER NOT NULL, level TEXT NOT NULL, message TEXT NOT NULL,
  progress REAL, PRIMARY KEY (job_id, seq));
CREATE TABLE setting (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL, updated_by TEXT);
CREATE TABLE notification_channel (id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('email','webhook')),
  name TEXT NOT NULL, config_enc BLOB NOT NULL, events TEXT NOT NULL CHECK (json_valid(events)), enabled INTEGER NOT NULL DEFAULT 1);
CREATE TABLE download_stat (day INTEGER NOT NULL, repo_id TEXT NOT NULL, package_name TEXT NOT NULL,
  arch TEXT NOT NULL, count INTEGER NOT NULL, bytes INTEGER NOT NULL,
  PRIMARY KEY (day, repo_id, package_name, arch));
```

## Migrations suivantes

Chaque migration ajoutée après `0001` est reproduite ici dans son propre bloc, comparé au fichier par
`test/integration/db/schema.test.ts`.

### 0002_audit_chain

Chaînage de l'audit imposé par la base (SEC-21). Le hachage d'une entrée se recalcule depuis l'export :
`hash = SHA-256(prev_hash + "\n" + JSON.stringify([seq, at, actor, ip, action, target, details]))`, en
UTF-8, avec le `JSON.stringify` d'ECMAScript (sans espaces) ; `prev_hash` de la première entrée vaut 64
zéros. `details` y figure comme une chaîne : le texte JSON canonique stocké (`src/domain/audit.ts`), au
sens de RFC 8785 (clés triées par unités de code UTF-16, nombres au format ECMAScript, aucun espace),
où un demi-caractère UTF-16 isolé est échappé en `\udXXX` et tout autre caractère reste en UTF-8.
`actor`, `action`, `ip` et `target` sont refusés à l'enregistrement s'ils contiennent un demi-caractère
isolé ou un caractère invisible (contrôle, format, ignorable par défaut, séparateur de ligne ou de
paragraphe), comme les noms de clés de `details` ; les valeurs de `details` refusent les mêmes caractères,
sauf tabulation et fins de ligne. Aucune chaîne de `details` ni `target` ne peut contenir un jeton d'API
(préfixe `lkm_`), une URI `otpauth:` ou une clé privée armurée, et une clé de `details` dont le nom évoque
un secret est refusée. Ces contrôles portent sur le texte canonique relu, celui qui est stocké
(`src/domain/audit.ts`). Un point de contrôle signe le JSON canonique de
`{seq, hash, at}` avec la clé d'audit dédiée du signataire (`key_id`, non retirée). `lockmaster serve`
fait signer le premier dès son premier démarrage, puis un dès 1000 entrées non couvertes ou 1 h après le
précédent (vérifié à chaque minute et au démarrage)
(`src/modules/audit/checkpoint-schedule.ts`, non réglable) ; chacun est journalisé (`audit.checkpoint.created`,
avec `seq` et `hash`) : exporté hors hôte par journald, ce journal fournit l'ancre de
`audit verify --anchor`. La purge ne retire
que les plus anciennes entrées déjà couvertes par un point de contrôle. Les décisions deviennent aussi
insupprimables.

```sql
-- Chaînage de l'audit imposé par la base et points de contrôle immuables (docs/05, SEC-21).
-- Le hachage lui-même n'est pas recalculable en SQL : `lockmaster audit verify` le contrôle.

-- Clé d'audit qui a signé le point de contrôle (NULL seulement pour une ligne antérieure à 0002).
ALTER TABLE audit_checkpoint ADD COLUMN key_id TEXT REFERENCES signing_key(id);

-- Entrée suivante : seq = dernière + 1 et prev_hash = hash de la dernière ; table vide (purgée en entier) :
-- suite du dernier point de contrôle, qui couvre alors la tête purgée (voir audit_event_purge), sinon
-- genèse. Bloque aussi INSERT OR REPLACE, un seq omis et un hachage qui n'est pas du texte hexadécimal.
CREATE TRIGGER audit_event_chain BEFORE INSERT ON audit_event
  WHEN NEW.seq IS NOT coalesce((SELECT max(seq) FROM audit_event), (SELECT max(seq) FROM audit_checkpoint), 0) + 1
    OR NEW.prev_hash IS NOT coalesce((SELECT hash FROM audit_event ORDER BY seq DESC LIMIT 1),
                                     (SELECT hash FROM audit_checkpoint ORDER BY seq DESC LIMIT 1),
                                     '0000000000000000000000000000000000000000000000000000000000000000')
    OR typeof(NEW.hash) <> 'text' OR length(NEW.hash) <> 64 OR NEW.hash GLOB '*[^0-9a-f]*'
  BEGIN SELECT RAISE(ABORT, 'audit chain mismatch'); END;

-- Purge (seule suppression permise, avec audit.purge_in_progress, trigger audit_no_delete de 0001) : une à
-- une, de la plus ancienne, et seulement sous un point de contrôle. La fin de la chaîne ne se tronque
-- jamais, et après une purge complète la suite reprend après la tête purgée, sans réutiliser de numéro.
CREATE TRIGGER audit_event_purge BEFORE DELETE ON audit_event
  WHEN OLD.seq > coalesce((SELECT max(seq) FROM audit_checkpoint), 0)
    OR OLD.seq <> (SELECT min(seq) FROM audit_event)
  BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;

-- Point de contrôle : hachage textuel de l'entrée qu'il couvre, numéro encore libre, clé d'audit connue et
-- non retirée.
CREATE TRIGGER audit_checkpoint_chain BEFORE INSERT ON audit_checkpoint
  WHEN typeof(NEW.hash) <> 'text'
    OR NEW.hash IS NOT (SELECT hash FROM audit_event WHERE seq = NEW.seq)
    OR EXISTS (SELECT 1 FROM audit_checkpoint WHERE seq = NEW.seq)
    OR NOT EXISTS (SELECT 1 FROM signing_key WHERE id = NEW.key_id AND purpose = 'audit' AND state <> 'retired')
  BEGIN SELECT RAISE(ABORT, 'audit checkpoint mismatch'); END;
CREATE TRIGGER audit_checkpoint_no_update BEFORE UPDATE ON audit_checkpoint
  BEGIN SELECT RAISE(ABORT, 'audit checkpoint is append-only'); END;
CREATE TRIGGER audit_checkpoint_no_delete BEFORE DELETE ON audit_checkpoint
  BEGIN SELECT RAISE(ABORT, 'audit checkpoint is append-only'); END;

-- Décisions append-only aussi contre la suppression : avec recursive_triggers, un remplacement (OR REPLACE)
-- passe par une suppression, donc ne peut plus changer un verdict. Un paquet supprimé garde sa ligne
-- (état `deleted`) : la cascade depuis package_version est refusée elle aussi.
CREATE TRIGGER decision_no_delete BEFORE DELETE ON decision
  BEGIN SELECT RAISE(ABORT, 'decision is append-only'); END;

-- Une seule clé d'audit active à la fois (les retirées restent pour vérifier les anciens points de contrôle).
CREATE UNIQUE INDEX signing_key_one_active_audit ON signing_key(purpose) WHERE purpose = 'audit' AND state = 'active';
```

### 0003_package_state

Garanties de la machine à états des paquets (docs/04 §1) tenues par la base même face à une écriture
directe : insertion hors des états du pipeline (resserrée par 0007 : en `received` seulement), cause d'un rejet obligatoire et non réécrite, rejet pour
malware, format ou sans cause définitif, suppression définitive, passage en `approved` depuis `scanning`
ou `pending_review` seulement et subordonné à une décision `allow`/`warn` de la bonne source prise depuis
l'entrée dans l'état courant, auteur d'une décision humaine qui est un compte existant, 4 yeux sur la
levée d'un blocage. `validation_started_at` borne les analyses qui comptent pour la tentative en cours.

```sql
-- Garanties de la machine à états des paquets imposées par la base (docs/04 §1, S7, S8, SEC-25).
-- src/modules/pipeline/transition.ts les applique déjà ; ces triggers tiennent face à une écriture directe.

-- Cause d'un rejet, fixée par l'événement qui y mène (format, malware, politique, décision humaine) :
-- obligatoire pour entrer dans l'état rejected, conservée à la suppression, absente ailleurs.
ALTER TABLE package_version ADD COLUMN rejection TEXT CHECK (rejection IN ('format','malware','policy','human'));
-- Début de la dernière validation : les analyses d'une tentative précédente ne comptent pas.
ALTER TABLE package_version ADD COLUMN validation_started_at INTEGER;

-- Insertion : jamais dans un état intermédiaire du pipeline, jamais avec une cause (un rejet levable
-- inséré directement contournerait les analyses). Un rejet inséré sans cause est définitif (ci-dessous).
CREATE TRIGGER package_insert_state BEFORE INSERT ON package_version
  WHEN NEW.state IN ('validating','scanning','pending_review') OR NEW.rejection IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'package inserted in a pipeline state'); END;
CREATE TRIGGER package_rejection_cause_u BEFORE UPDATE OF state, rejection ON package_version
  WHEN (NEW.state = 'rejected' AND NEW.rejection IS NULL)
    OR (NEW.state NOT IN ('rejected','deleted') AND NEW.rejection IS NOT NULL)
  BEGIN SELECT RAISE(ABORT, 'package rejection cause mismatch'); END;
-- Seul un blocage de politique ou humain se lève : un rejet pour malware, pour format invalide ou sans
-- cause connue ne sort que par la suppression. Aucune cause ne se réécrit (un malware ne devient pas un
-- blocage de politique).
CREATE TRIGGER package_rejection_final BEFORE UPDATE OF state, rejection ON package_version
  WHEN OLD.state = 'rejected'
   AND ((coalesce(OLD.rejection, 'unknown') NOT IN ('policy','human') AND NEW.state <> 'deleted')
     OR (NEW.state IN ('rejected','deleted') AND NEW.rejection IS NOT OLD.rejection))
  BEGIN SELECT RAISE(ABORT, 'package rejection is final'); END;
-- La suppression est définitive.
CREATE TRIGGER package_deleted_final BEFORE UPDATE OF state, rejection ON package_version
  WHEN OLD.state = 'deleted' AND (NEW.state <> 'deleted' OR NEW.rejection IS NOT OLD.rejection)
  BEGIN SELECT RAISE(ABORT, 'package deletion is final'); END;
-- Revue : on n'y entre que depuis l'analyse (politique), un rejet levé, un paquet publié retiré, jamais
-- sans être passé par les analyses.
CREATE TRIGGER package_review_entry BEFORE UPDATE OF state ON package_version
  WHEN NEW.state = 'pending_review' AND OLD.state NOT IN ('scanning','rejected','approved','pending_review')
  BEGIN SELECT RAISE(ABORT, 'review entered from a forbidden state'); END;
-- Passage en approved : seulement depuis scanning (décision de politique) ou pending_review (décision
-- humaine), avec une décision allow ou warn prise depuis l'entrée dans l'état courant (4 yeux :
-- decision_four_eyes de 0001).
CREATE TRIGGER package_approved_decision BEFORE UPDATE OF state ON package_version
  WHEN NEW.state = 'approved' AND OLD.state <> 'approved'
   AND (OLD.state NOT IN ('scanning','pending_review')
     OR NOT EXISTS (SELECT 1 FROM decision
                    WHERE package_id = NEW.id AND verdict IN ('allow','warn') AND created_at >= OLD.updated_at
                      AND source = CASE OLD.state WHEN 'scanning' THEN 'policy' ELSE 'human' END))
  BEGIN SELECT RAISE(ABORT, 'approval requires an allow decision'); END;

-- Décision humaine : son auteur est un compte existant (decision.actor n'a pas de clé étrangère), sinon
-- le trigger des 4 yeux comparerait le déposant à un identifiant de jeton ou à une chaîne vide.
CREATE TRIGGER decision_human_account BEFORE INSERT ON decision
  WHEN NEW.source = 'human' AND NOT EXISTS (SELECT 1 FROM account WHERE id = NEW.actor)
  BEGIN SELECT RAISE(ABORT, 'human decision requires an existing account'); END;
-- Levée d'un blocage : 4 yeux aussi (docs/04 §1), même réglage que decision_four_eyes.
CREATE TRIGGER decision_four_eyes_lift BEFORE INSERT ON decision
  WHEN NEW.source = 'human' AND NEW.verdict = 'review'
   AND (SELECT state FROM package_version WHERE id = NEW.package_id) = 'rejected'
   AND NEW.actor = (SELECT uploaded_by FROM package_version WHERE id = NEW.package_id)
   AND (SELECT value FROM setting WHERE key = 'review.allow_self_approval') IS NOT '1'
  BEGIN SELECT RAISE(ABORT, 'four-eyes: uploader cannot lift own block'); END;
```

### 0004_finding_kev_unknown

`finding.in_kev` accepte NULL : appartenance au catalogue KEV inconnue (catalogue jamais chargé ou
relu depuis plus de 7 jours), écrite telle quelle par le pipeline et relue comme inconnue par la file de
revue, ce qui mène la règle `kev` à la revue (docs/04 §3).

```sql
-- Appartenance d'un constat au catalogue KEV : inconnue (NULL) tant que le catalogue n'a jamais été chargé
-- ou qu'il est périmé (docs/04 §2.4). Ramenée à 0, une règle `in_kev` réévaluée depuis la base (revue,
-- re-matching) mènerait à `allow` au lieu de la revue (docs/04 §3). SQLite ne modifie pas la contrainte
-- d'une colonne : la table est reconstruite à l'identique, in_kev sans NOT NULL ni valeur par défaut.
CREATE TABLE finding_new (
  id          INTEGER PRIMARY KEY,
  scan_run_id TEXT NOT NULL REFERENCES scan_run(id) ON DELETE CASCADE,
  package_id  TEXT NOT NULL REFERENCES package_version(id) ON DELETE CASCADE,
  vuln_id     TEXT NOT NULL,
  severity    TEXT NOT NULL CHECK (severity IN ('unknown','negligible','low','medium','high','critical')),
  cvss        REAL, epss REAL, epss_percentile REAL,
  in_kev      INTEGER CHECK (in_kev IN (0, 1)),   -- NULL = inconnu
  fix_state   TEXT, fix_versions TEXT,
  first_seen  INTEGER NOT NULL
);
INSERT INTO finding_new (id, scan_run_id, package_id, vuln_id, severity, cvss, epss, epss_percentile, in_kev,
                         fix_state, fix_versions, first_seen)
  SELECT id, scan_run_id, package_id, vuln_id, severity, cvss, epss, epss_percentile, in_kev,
         fix_state, fix_versions, first_seen
  FROM finding;
DROP TABLE finding;
ALTER TABLE finding_new RENAME TO finding;
CREATE INDEX finding_pkg ON finding(package_id);
CREATE INDEX finding_vuln ON finding(vuln_id);
```

### 0005_repository_apk_sign_mode

`repository` refuse un dépôt `apk` en mode `resign` (ADR-0017, décision 4).

```sql
-- lockmaster:foreign_keys=off
-- Un dépôt apk est toujours en mode `preserve` : ses paquets sont publiés sans re-signature (ADR-0017,
-- décision 4). SQLite n'ajoute pas de contrainte à une table existante : elle est reconstruite à
-- l'identique, avec le CHECK. Un dépôt apk en `resign` passe en `preserve`, seul mode qui ait un sens pour
-- lui ; l'application n'en a jamais créé, seule une écriture directe en base a pu le faire : pas d'entrée
-- d'audit. Clés étrangères désactivées : d'autres tables référencent repository.
CREATE TABLE repository_new (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64 AND name GLOB '[a-z0-9]*' AND name NOT GLOB '*[^a-z0-9.-]*' AND name NOT LIKE '%..%'),
  format      TEXT NOT NULL CHECK (format IN ('deb','rpm','apk')),
  distro      TEXT NOT NULL,
  codename    TEXT,
  components  TEXT NOT NULL DEFAULT '["main"]' CHECK (json_valid(components)),
  sign_mode   TEXT NOT NULL DEFAULT 'resign' CHECK (sign_mode IN ('preserve','resign')),
  signing_key_id TEXT REFERENCES signing_key(id),
  require_auth INTEGER NOT NULL DEFAULT 1 CHECK (require_auth IN (0,1)),
  allowed_names TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(allowed_names)),
  origin_label TEXT NOT NULL,
  policy_id   TEXT REFERENCES policy(id),
  created_at  INTEGER NOT NULL,
  CHECK (format <> 'apk' OR sign_mode = 'preserve')
);
INSERT INTO repository_new (id, name, format, distro, codename, components, sign_mode, signing_key_id,
                            require_auth, allowed_names, origin_label, policy_id, created_at)
  SELECT id, name, format, distro, codename, components,
         CASE format WHEN 'apk' THEN 'preserve' ELSE sign_mode END,
         signing_key_id, require_auth, allowed_names, origin_label, policy_id, created_at
  FROM repository;
DROP TABLE repository;
ALTER TABLE repository_new RENAME TO repository;
```

### 0006_generation_files_sha256

`generation` garde l'empreinte de ses fichiers signés, comparée à chaque relecture du staging. Le texte haché
est le JSON des paires `[chemin, sha256]`, triées par chemin, sans espace (`stagedFilesDigest`).

```sql
-- Empreinte des fichiers signés d'une génération, telle que construite (ADR-0003) : SHA-256 de la liste triée
-- des chemins et de leurs empreintes. Une ancienne génération du même canal, copiée à la place de la
-- dernière en staging, a des signatures valides : seule cette empreinte la distingue. NULL = génération
-- antérieure à cette migration, reconstruite au lieu d'être renvoyée.
ALTER TABLE generation ADD COLUMN files_sha256 TEXT CHECK (
  files_sha256 IS NULL
  OR (typeof(files_sha256) = 'text' AND length(files_sha256) = 64 AND files_sha256 NOT GLOB '*[^0-9a-f]*')
);
```

### 0007_package_insert_received

Un paquet n'est inséré qu'en `received`, sans cause de rejet : 0003 ne refusait que les états intermédiaires du
pipeline, et une insertion directe en `approved` aurait rendu un paquet publiable sans analyse ni décision,
comme l'ancien drapeau de test de M3. Seul un rejet sans cause reste insérable : il est définitif.

```sql
-- Insertion d'un paquet en received seulement (docs/04 §1, invariant 1) : 0003 ne refusait que les états
-- intermédiaires du pipeline, et une insertion directe en approved aurait rendu un paquet publiable sans
-- analyse ni décision. Seule exception, un rejet sans cause : définitif (package_rejection_final), il ne mène
-- jamais à une publication. Jamais de cause à l'insertion (un rejet levable contournerait les analyses).
DROP TRIGGER package_insert_state;
CREATE TRIGGER package_insert_state BEFORE INSERT ON package_version
  WHEN NEW.state NOT IN ('received','rejected') OR NEW.rejection IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'package must be inserted as received'); END;
```

### 0008_rematch

Re-matching quotidien (docs/04 §5) : index des lectures par paquet (dernière analyse d'un type, constats d'une
analyse), couples règle-vulnérabilité de chaque évaluation au complet avec verdict et certitude, aggravation en
cours et série d'échecs ouverte de chaque paquet publié, retraits automatiques comptés par le plafond de
24 heures. L'audit (`pkg.rematch_escalated`,
`pkg.rematch_failed`, `pkg.rematch_recovered`) reste écrit ; ces tables en gardent l'état courant pour les
rapports, sans relire le journal.

```sql
-- Re-matching quotidien (docs/04 §5).
-- Lectures par paquet de la dernière analyse d'un type et des constats d'une analyse, à chaque passage et à
-- chaque rapport : sans index, un parcours complet de scan_run par paquet.
CREATE INDEX scan_run_package_scanner ON scan_run(package_id, scanner, started_at);
CREATE INDEX finding_scan_run ON finding(scan_run_id);

-- Couples règle-vulnérabilité de chaque évaluation de la politique (scan_run `policy`) qui retiendraient le
-- paquet, au complet (le résumé d'affichage est borné), avec leur verdict et leur certitude : le re-matching
-- les compare à ceux de l'évaluation acceptée à l'approbation et de la précédente. vuln_id vide : règle de
-- paquet. certain = 0 : le couple ne tient qu'à un fait inconnu (flux périmé).
CREATE TABLE policy_match (
  scan_run_id TEXT NOT NULL REFERENCES scan_run(id) ON DELETE CASCADE,
  rule_id     TEXT NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 64),
  vuln_id     TEXT NOT NULL CHECK (length(vuln_id) <= 128),
  verdict     TEXT NOT NULL CHECK (verdict IN ('review','block')),
  certain     INTEGER NOT NULL CHECK (certain IN (0,1)),
  PRIMARY KEY (scan_run_id, rule_id, vuln_id)
) WITHOUT ROWID;

-- Aggravation en cours d'un paquet publié : couples non acceptés de sa dernière évaluation (JSON borné),
-- supprimée quand elle disparaît ou que le paquet n'est plus approuvé. Lue par le rapport.
CREATE TABLE rematch_escalation (
  package_id   TEXT PRIMARY KEY REFERENCES package_version(id) ON DELETE CASCADE,
  verdict      TEXT NOT NULL CHECK (verdict IN ('review','block')),
  unaccepted   TEXT NOT NULL CHECK (json_valid(unaccepted)),
  escalated_at INTEGER NOT NULL
);

-- Série d'échecs ouverte du re-matching d'un paquet (code du premier échec), fermée par un passage réussi ou
-- quand le paquet n'est plus approuvé. Chaque ouverture et fermeture est aussi auditée.
CREATE TABLE rematch_failure (
  package_id TEXT PRIMARY KEY REFERENCES package_version(id) ON DELETE CASCADE,
  code       TEXT NOT NULL CHECK (length(code) BETWEEN 1 AND 64),
  failed_at  INTEGER NOT NULL
);

-- Retraits automatiques du re-matching, comptés sur 24 heures glissantes par le plafond (docs/04 §5) : le
-- compte tient malgré les passages répétés, les rejeux et les redémarrages. Sans clé étrangère, pour qu'un
-- paquet supprimé depuis compte encore ; les lignes sorties de la fenêtre sont effacées à chaque passage.
CREATE TABLE rematch_retirement (
  package_id TEXT NOT NULL CHECK (length(package_id) BETWEEN 1 AND 64),
  retired_at INTEGER NOT NULL
);
CREATE INDEX rematch_retirement_at ON rematch_retirement(retired_at);
```

### 0009_package_resignature

Re-signature des RPM d'un dépôt en mode `resign` (docs/03 §3.4, docs/04 §1, SEC-25). Une fois la re-signature
achevée, `package_version.artifact` est l'artefact re-signé et `original` garde le contenu reçu. La base refuse
elle-même tout autre changement de contenu et toute entrée dans un canal d'un RPM qui n'est pas re-signé.

Une nouvelle re-signature du même paquet (rotation de clé, après M5) ne demande pas de migration : `requested_at`
dépasse `completed_at`, l'ancien artefact reste celui du paquet, puis le nouveau, dérivé du même `original` et signé par
une clé du même dépôt, le remplace. Une ligne achevée ne redevient pas vide et ne se supprime pas tant que le paquet
est dans un canal. Un dépôt rpm qui a des paquets garde son mode de signature : passer de `resign` à `preserve`
laisserait entrer des RPM sans signature connue du client, et l'inverse garderait au canal des RPM jamais re-signés.

`candidate` nomme le blob qu'un essai a écrit sans encore le retenir : l'essai suivant le supprime. Un arrêt entre
l'écriture de ce blob et l'enregistrement de son nom laisse un blob qu'aucune ligne ne cite, sans autre effet que sa
place sur le disque. Un ramassage des blobs devra garder ceux de `artifact` (dont `original`) et de `candidate`.

```sql
-- Re-signature des RPM d'un dépôt en mode `resign` (docs/03 §3.4, docs/04 §1, SEC-25).
-- Une ligne par paquet approuvé d'un tel dépôt. En attente : completed_at NULL (première re-signature, le paquet est
-- hors de tout canal) ou requested_at > completed_at (nouvelle demande : l'artefact précédent reste celui du paquet
-- jusqu'au suivant). artifact.derived_from ne suffit pas : il est commun à tous les dépôts, et un RPM re-signé par
-- l'un peut être déposé dans un autre.
CREATE TABLE package_resignature (
  package_id      TEXT PRIMARY KEY REFERENCES package_version(id) ON DELETE CASCADE,
  original        TEXT NOT NULL REFERENCES artifact(sha256),   -- contenu reçu, toujours la source
  candidate       TEXT CHECK (length(candidate) = 64),         -- blob écrit par un essai, pas encore retenu
  resigned        TEXT REFERENCES artifact(sha256) CHECK (resigned <> original),
  key_fingerprint TEXT CHECK (length(key_fingerprint) BETWEEN 40 AND 64),  -- clé du dépôt qui a signé
  requested_by    TEXT,                                        -- compte qui a approuvé, NULL pour la politique
  requested_at    INTEGER NOT NULL,
  completed_at    INTEGER,
  last_error      TEXT CHECK (length(last_error) BETWEEN 1 AND 64),
  failures        INTEGER NOT NULL DEFAULT 0 CHECK (failures >= 0),        -- échecs de suite avec last_error
  CHECK ((resigned IS NULL) = (completed_at IS NULL) AND (key_fingerprint IS NULL) = (completed_at IS NULL))
);

-- D'un fichier publié à son paquet (ramassage, à chaque bascule), et d'un original à ses fichiers re-signés (retrait) :
-- sans eux, la première recherche relit tous les paquets pour chaque fichier et bloque le fil principal.
CREATE INDEX package_version_artifact ON package_version(artifact);
CREATE INDEX artifact_derived_from ON artifact(derived_from) WHERE derived_from IS NOT NULL;

-- Une ligne naît en attente,et INSERT OR REPLACE n'efface pas celle qui existe.
CREATE TRIGGER package_resignature_new BEFORE INSERT ON package_resignature
  WHEN NEW.completed_at IS NOT NULL
    OR EXISTS (SELECT 1 FROM package_resignature WHERE package_id = NEW.package_id)
  BEGIN SELECT RAISE(ABORT, 'resignature must be requested once, and start pending'); END;
CREATE TRIGGER package_resignature_original_i BEFORE INSERT ON package_resignature
  WHEN NEW.original IS NOT (SELECT artifact FROM package_version WHERE id = NEW.package_id)
  BEGIN SELECT RAISE(ABORT, 'resignature original must be the package artifact'); END;
CREATE TRIGGER package_resignature_original_u BEFORE UPDATE OF package_id, original ON package_resignature
  WHEN NEW.original <> OLD.original OR NEW.package_id <> OLD.package_id
  BEGIN SELECT RAISE(ABORT, 'resignature original is immutable'); END;
-- Achevée, elle ne peut que céder la place à une autre : artefact dérivé du même original, clé du même dépôt.
CREATE TRIGGER package_resignature_done_u BEFORE UPDATE ON package_resignature
  WHEN OLD.completed_at IS NOT NULL AND NEW.completed_at IS NULL
  BEGIN SELECT RAISE(ABORT, 'completed resignature cannot be undone'); END;
CREATE TRIGGER package_resignature_result_u BEFORE UPDATE OF resigned, key_fingerprint ON package_resignature
  WHEN NEW.resigned IS NOT NULL
   AND (NOT EXISTS (SELECT 1 FROM artifact WHERE sha256 = NEW.resigned AND derived_from = NEW.original)
     OR NOT EXISTS (SELECT 1 FROM signing_key k JOIN package_version p ON p.repo_id = k.repo_id
                    WHERE p.id = NEW.package_id AND k.purpose = 'repo' AND k.fingerprint = NEW.key_fingerprint))
  BEGIN SELECT RAISE(ABORT, 're-signed artifact must derive from the original, signed by a repository key'); END;
CREATE TRIGGER package_resignature_done_d BEFORE DELETE ON package_resignature
  WHEN OLD.completed_at IS NOT NULL
   AND EXISTS (SELECT 1 FROM channel_entry WHERE package_id = OLD.package_id)
  BEGIN SELECT RAISE(ABORT, 'resignature of a package in a channel cannot be deleted'); END;
-- Le contenu d'un paquet ne change que pour l'artefact re-signé enregistré pour lui, dérivé de son original.
CREATE TRIGGER package_artifact_resigned BEFORE UPDATE OF artifact ON package_version
  WHEN NEW.artifact <> OLD.artifact
   AND NOT EXISTS (SELECT 1 FROM package_resignature r JOIN artifact a ON a.sha256 = r.resigned
                   WHERE r.package_id = NEW.id AND r.resigned = NEW.artifact AND a.derived_from = r.original)
  BEGIN SELECT RAISE(ABORT, 'package artifact can only become its re-signed artifact'); END;
-- Le dépôt d'un paquet fixe ses motifs de noms, sa clé et son mode de signature : en changer contournerait les trois.
CREATE TRIGGER package_repository_immutable BEFORE UPDATE OF repo_id ON package_version
  WHEN NEW.repo_id <> OLD.repo_id
  BEGIN SELECT RAISE(ABORT, 'package repository is immutable'); END;
-- L'entrée dans un canal est la seule porte vers une génération : un RPM à re-signer ne la passe qu'avec l'artefact
-- que la clé du dépôt a signé, et sans demande en attente.
CREATE TRIGGER channel_entry_resigned BEFORE INSERT ON channel_entry
  WHEN EXISTS (SELECT 1 FROM package_version p JOIN repository repo ON repo.id = p.repo_id
               WHERE p.id = NEW.package_id AND repo.format = 'rpm' AND repo.sign_mode = 'resign'
                 AND NOT EXISTS (SELECT 1 FROM package_resignature r
                                 WHERE r.package_id = p.id AND r.resigned = p.artifact
                                   AND r.completed_at >= r.requested_at))
  BEGIN SELECT RAISE(ABORT, 'rpm must be re-signed before entering a channel'); END;
CREATE TRIGGER channel_entry_resigned_u BEFORE UPDATE OF package_id ON channel_entry
  WHEN NEW.package_id <> OLD.package_id
  BEGIN SELECT RAISE(ABORT, 'channel entry package is immutable'); END;
-- Les deux modes n'ont pas les mêmes garanties : un dépôt rpm qui a des paquets garde le sien.
CREATE TRIGGER repository_sign_mode_rpm BEFORE UPDATE OF sign_mode, format ON repository
  WHEN (NEW.sign_mode <> OLD.sign_mode OR NEW.format <> OLD.format) AND 'rpm' IN (OLD.format, NEW.format)
   AND EXISTS (SELECT 1 FROM package_version WHERE repo_id = OLD.id)
  BEGIN SELECT RAISE(ABORT, 'rpm repository with packages cannot change its sign mode'); END;
```

### 0010_package_index_cost

Coûts d'un paquet pour les budgets d'un canal (docs/04 §3.1). Ils s'enregistrent à la décision du pipeline, et sont
recalculés pour les paquets reçus avant cette migration : elle-même n'en écrit aucun, car un coût apk demande de relire
l'archive. Un RPM re-signé garde le coût du fichier reçu : seuls changent dans l'index quelques chiffres (taille du
fichier, place de l'en-tête).

```sql
-- Ce qu'un paquet ajoute à l'index de chaque architecture qui le liste (docs/04 §3.1), calculé à l'analyse. Une ligne par
-- budget de son format ; aucune pour un deb. Une ligne absente est un coût inconnu, jamais un coût nul.
CREATE TABLE package_index_cost (
  package_id TEXT NOT NULL REFERENCES package_version(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL CHECK (kind IN ('apk-resolution','apk-directoryless','rpm-index-bytes')),
  cost       INTEGER NOT NULL CHECK (typeof(cost) = 'integer' AND cost BETWEEN 0 AND 9007199254740991),
  PRIMARY KEY (package_id, kind)
) WITHOUT ROWID;

-- Total d'un canal, lu à chaque entrée : dans la table, `state` vient après les métadonnées et la liste des fichiers, qu'il
-- faudrait parcourir pour chaque paquet.
CREATE INDEX package_version_budget ON package_version(repo_id, state, arch, name, id);
```

### 0011_access_request

Demandes sur les droits d'accès soumises aux 4 yeux (SEC-18, docs/02 §3.5), écrites par
`src/modules/auth/identity/`. Le contenu est immuable, la décision définitive, et la ligne ne se supprime pas ;
une seule demande en attente par changement. La base refuse d'elle-même qu'un demandeur applique sa demande, et
n'admet une application sans décideur qu'en mode `delay`, 24 heures au moins après la demande.

La même migration ajoute à `account` son créateur (affiché à l'approbateur) et la confirmation par l'hôte de sa
désactivation. Sur une base existante, créateur inconnu (`NULL`) et désactivation non confirmée.

Elle crée aussi `account_controller`, le journal en ajout seul des admins qui ont pu ouvrir le compte d'un autre. Le
fait le plus récent du compte dit s'il peut être proposé à un rôle admin, maintainer ou de secours (il ne le peut pas
après `created`, `password` ou `email`) ; les contrôleurs inscrits depuis la dernière ligne `lifted` sont écartés des
décisions. Sur une base existante la table est vide : rien ne dit qui a créé les comptes d'avant.

```sql
-- Demandes à 4 yeux sur les droits d'accès (SEC-18, docs/02 §3.5) : rôle admin ou maintainer lié ou retiré,
-- composition ou suppression d'un groupe qui en porte un, réactivation d'un compte qui en détient un.
-- `change` : changement exact demandé ; `summary` : ce que l'approbateur lit ; `state_digest` : empreinte de
-- l'état (groupe, rôles, membres, compte) au moment de la demande, recalculée à l'application.
-- mode `approval` : un autre admin décide. mode `delay` : seul admin de l'instance, application après 24 heures.
CREATE TABLE access_request (
  id           TEXT PRIMARY KEY,
  change       TEXT NOT NULL CHECK (json_valid(change)),
  summary      TEXT NOT NULL CHECK (json_valid(summary)),
  state_digest TEXT NOT NULL CHECK (length(state_digest) = 64),
  mode         TEXT NOT NULL CHECK (mode IN ('approval','delay')),
  requested_by TEXT NOT NULL REFERENCES account(id),
  requested_at INTEGER NOT NULL,
  apply_after  INTEGER,
  expires_at   INTEGER NOT NULL,
  state        TEXT NOT NULL CHECK (state IN ('pending','applied','rejected','cancelled','expired','stale')),
  decided_by   TEXT REFERENCES account(id),      -- NULL : application différée, expiration ou état périmé
  decided_at   INTEGER,
  reason       TEXT CHECK (length(reason) <= 500),
  CHECK (expires_at > requested_at),
  CHECK ((mode = 'delay') = (apply_after IS NOT NULL)),
  CHECK (apply_after IS NULL OR apply_after >= requested_at + 86400000),
  CHECK ((state = 'pending') = (decided_at IS NULL)),
  CHECK (state <> 'pending' OR decided_by IS NULL),
  -- 4 yeux : jamais le demandeur ; sans décideur, seulement en mode différé et une fois le délai passé.
  CHECK (state <> 'applied' OR decided_at < expires_at),
  CHECK (state <> 'applied' OR decided_by IS NOT requested_by),
  CHECK (state <> 'applied' OR decided_by IS NOT NULL OR (mode = 'delay' AND decided_at >= apply_after)),
  CHECK (state <> 'rejected' OR (decided_by IS NOT NULL AND decided_by <> requested_by)),
  CHECK (state <> 'cancelled' OR decided_by IS requested_by)
);
CREATE UNIQUE INDEX access_request_pending ON access_request(change) WHERE state = 'pending';
CREATE INDEX access_request_state ON access_request(state, requested_at);
CREATE TRIGGER access_request_insert BEFORE INSERT ON access_request WHEN NEW.state <> 'pending'
  BEGIN SELECT RAISE(ABORT, 'access request must be created pending'); END;
CREATE TRIGGER access_request_content BEFORE UPDATE OF id, change, summary, state_digest, mode, requested_by,
  requested_at, apply_after, expires_at ON access_request
  BEGIN SELECT RAISE(ABORT, 'access request content is immutable'); END;
CREATE TRIGGER access_request_final BEFORE UPDATE ON access_request WHEN OLD.state <> 'pending'
  BEGIN SELECT RAISE(ABORT, 'access request decision is final'); END;
CREATE TRIGGER access_request_no_delete BEFORE DELETE ON access_request
  BEGIN SELECT RAISE(ABORT, 'access request is append-only'); END;
-- Qui a créé le compte : identifiant d'un compte, ou `cli:<utilisateur>` ; NULL : inconnu.
ALTER TABLE account ADD COLUMN created_by TEXT;
-- Désactivation faite ou confirmée par la CLI. Sans elle, un admin désactivé compte encore comme second admin.
ALTER TABLE account ADD COLUMN disabled_by_host INTEGER NOT NULL DEFAULT 0 CHECK (disabled_by_host IN (0,1));
-- Admins qui ont pu ouvrir le compte d'un autre, en ajout seul (SEC-18).
-- created, password, email : ce que l'admin `admin_id` a choisi. Il ne décide plus jamais pour ce compte.
-- reclaimed : mot de passe changé par le titulaire ou l'hôte ; le compte peut de nouveau être proposé à un rôle admin,
-- maintainer ou de secours, mais ses contrôleurs restent écartés de la décision.
-- lifted : l'hôte lève l'effet de toutes les lignes précédentes du compte.
CREATE TABLE account_controller (
  seq        INTEGER PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES account(id),
  admin_id   TEXT REFERENCES account(id),
  reason     TEXT NOT NULL CHECK (reason IN ('created','password','email','reclaimed','lifted')),
  at         INTEGER NOT NULL,
  CHECK ((reason IN ('created','password','email')) = (admin_id IS NOT NULL)),
  CHECK (admin_id IS NOT account_id)
);
CREATE INDEX account_controller_account ON account_controller(account_id, seq);
-- Un INSERT OR REPLACE efface sans déclencher le trigger de suppression : le numéro déjà pris est refusé avant.
CREATE TRIGGER account_controller_replace BEFORE INSERT ON account_controller
  WHEN EXISTS (SELECT 1 FROM account_controller WHERE seq = NEW.seq)
  BEGIN SELECT RAISE(ABORT, 'account controller is append-only'); END;
CREATE TRIGGER account_controller_order AFTER INSERT ON account_controller
  WHEN NEW.seq <> (SELECT max(seq) FROM account_controller)
  BEGIN SELECT RAISE(ABORT, 'account controller is append-only'); END;
CREATE TRIGGER account_controller_no_update BEFORE UPDATE ON account_controller
  BEGIN SELECT RAISE(ABORT, 'account controller is append-only'); END;
CREATE TRIGGER account_controller_no_delete BEFORE DELETE ON account_controller
  BEGIN SELECT RAISE(ABORT, 'account controller is append-only'); END;
```

## Export et vérification de l'audit

`lockmaster audit export` et `GET /audit/export?format=jsonl` (`src/modules/audit/export.ts`) écrivent une ligne
JSON par entrée, telle que stockée et par numéro croissant, puis une ligne par point de contrôle :

```
{"type":"event","seq":1,"at":1800000000000,"actor":"system","ip":null,"action":"system.init","target":null,"details":"{}","prev_hash":"000...0","hash":"..."}
{"type":"checkpoint","seq":1,"hash":"...","at":1800000000000,"key_id":"...","signature":"-----BEGIN PGP SIGNATURE-----\n..."}
```

`details` y reste le texte JSON canonique stocké (une chaîne) : un tiers recalcule `hash` avec la seule
formule de 0002_audit_chain, `SHA-256(prev_hash + "\n" + JSON.stringify([seq, at, actor, ip, action,
target, details]))`, et vérifie la signature d'un point de contrôle sur le JSON canonique de
`{seq, hash, at}` avec la clé publique d'audit `key_id` obtenue hors bande. Après une purge, la première
ligne `event` a pour `prev_hash` le `hash` du point de contrôle de numéro `seq - 1`. Les caractères
U+2028, U+2029 et U+0085, que certains lecteurs prennent pour une fin de ligne, sont toujours écrits en
séquence d'échappement JSON (`\u2028`, `\u2029`, `\u0085`) : la valeur relue est identique. Une destination
fermée avant la fin fait échouer l'export (`AUDIT_EXPORT_DESTINATION`). Un point de contrôle écrit pendant l'export, au-delà de la dernière
entrée lue, n'est pas exporté (pas de fausse troncature).

`lockmaster audit verify` (`src/modules/audit/verify.ts`) relit la chaîne par tranches et rend la première anomalie,
par numéro croissant : `CHAIN_BROKEN` (hachage recalculé différent, ou `prev_hash` qui ne prolonge pas
l'entrée précédente), `SEQ_GAP` (numéro manquant, ou première entrée sans genèse ni point de contrôle
juste avant elle), `CHECKPOINT_MISMATCH` (point de contrôle différent de l'entrée couverte),
`CHECKPOINT_SIGNATURE` (clé d'audit absente, signature invalide, ou date de signature trop éloignée du
`at` du point de contrôle : un `at` antidaté est refusé), `TRUNCATED` (dernière entrée en deçà du dernier
point de contrôle), `ANCHOR_MISMATCH` (ancre exportée hors hôte jamais retrouvée, ou retrouvée avec un
autre hachage). L'ancre est retrouvée comme entrée ou comme point de contrôle de son numéro : pour tenir
après une purge, elle doit être un point de contrôle exporté (une entrée purgée sans point de contrôle à son
numéro ne se vérifie plus). Les signatures sont vérifiées à leur propre date : une clé d'audit expirée ou
retirée depuis garde ses points de contrôle vérifiables. Une révocation forte (compromission, ou sans
motif, comme le certificat de révocation remis à la création) les invalide tous ; une révocation pour clé
retirée (`retired`) ou remplacée (`superseded`) ne vaut qu'à partir de sa date. Ces révocations sont lues
dans `signing_key.public_key` : qui réécrit le fichier peut y remettre la clé sans sa révocation, avec la
même empreinte. Face à lui, révoquer une clé épinglée, c'est retirer son empreinte de la liste épinglée :
tous ses points de contrôle sont alors refusés, ce qui est voulu pour une clé compromise. L'écart permis entre la
date de signature et `at` (`toleranceMs`, 5 minutes par défaut) doit être au moins égal au
`max_clock_skew` du signataire (`signer.toml`, 5 minutes par défaut, au plus 1 heure), sinon des points
signés à bon droit sont refusés ; `lockmaster audit verify` garde la valeur par défaut (aucun réglage à ce
jour). La vérification et l'export lisent la base par tranches, hors transaction : ils se lancent
sur une connexion dédiée, sans purge concurrente (une purge pendant la lecture ferait croire à un trou).

Un résultat valide dit ce qu'il garantit : `anchored` (ancre fournie et retrouvée), `keysPinned` (clés
d'audit épinglées par des empreintes obtenues hors de la base, auprès du signataire ou de l'opérateur) et
`uncovered` (entrées après le dernier point de contrôle, qu'aucune signature ne couvre). Sans ancre ni
empreintes, seule la cohérence interne de la base est vérifiée : qui réécrit le fichier peut tronquer la
queue, supprimer tous les points de contrôle et réécrire la chaîne depuis la genèse, ou substituer sa clé et
re-signer, sans que la vérification échoue. Les empreintes seules ne détectent ni la troncature de la queue
ni la suppression de tous les points : il faut l'ancre. L'ancre seule ne suffit pas non plus : sans
empreintes, un point de contrôle forgé au numéro de l'ancre, avec son hachage (lisible dans la base), la
fait « retrouver » alors que l'historique a été effacé. Une liste d'empreintes vide est refusée. `lockmaster audit verify --anchor <seq>:<hachage>
--trusted-fingerprint <empreinte>[,<empreinte>...]` affiche un avertissement explicite quand l'une manque ;
il sort avec le code 0 si la chaîne est valide, 1 sinon.

## Base du service de signature (`/var/lib/lockmaster-signer/signer.db`, ADR-0009)

Base SQLite **distincte**, lisible par le seul compte `lockmaster-signer`. L'application n'y a aucun accès.

```sql
CREATE TABLE key (
  id          TEXT PRIMARY KEY,                -- même identifiant que signing_key.id côté application
  kind        TEXT NOT NULL CHECK (kind IN ('openpgp','apk-rsa')),
  purpose     TEXT NOT NULL CHECK (purpose IN ('repo','audit')),
  fingerprint TEXT NOT NULL UNIQUE,
  public_key  TEXT NOT NULL,
  private_key_enc BLOB NOT NULL,               -- seal (clé maîtresse du SIGNATAIRE), AAD = table, colonne, id et
                                               -- empreinte de l'identité : une identité modifiée rend la clé indéchiffrable
  -- Identité liée à la clé, fixée à la création/rotation, modifiable seulement par la CLI locale :
  repo_name   TEXT, repo_format TEXT, origin_label TEXT,
  allowed_names TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(allowed_names)),
  state       TEXT NOT NULL CHECK (state IN ('active','rotating_in','rotating_out','retired')),
  created_at  INTEGER NOT NULL, expires_at INTEGER,
  CHECK ((purpose = 'audit') = (repo_name IS NULL))
);
CREATE TABLE signature_log (                   -- journal chaîné, append-only
  seq        INTEGER PRIMARY KEY,
  at         INTEGER NOT NULL,                 -- horloge du signataire, jamais une valeur reçue par le socket
  key_id     TEXT REFERENCES key(id),          -- NULL seulement pour un refus qui ne désigne aucune clé connue
  kind       TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 32),
                                               -- apt-release, rpm-repomd, rpm-header, apk-index,
                                               -- audit-checkpoint ; key-generate, key-rotate, key-retire ; unknown (refus)
  content_sha256 TEXT NOT NULL,                -- contenu signé, clé publique (cycle de vie) ou demande refusée
  request    TEXT NOT NULL CHECK (json_valid(request)),   -- contexte déclaré : dépôt, canal, génération, paquet
  outcome    TEXT NOT NULL CHECK (outcome IN ('signed','refused','done')),  -- done : cycle de vie d'une clé
  reason     TEXT,                             -- motif de refus
  prev_hash  TEXT NOT NULL,
  hash       TEXT NOT NULL,
  CHECK (outcome = 'refused' OR key_id IS NOT NULL)
);
CREATE TRIGGER signature_log_no_update BEFORE UPDATE ON signature_log BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER signature_log_no_delete BEFORE DELETE ON signature_log BEGIN SELECT RAISE(ABORT, 'append-only'); END;
-- Chaînage imposé par la base : seq suivant et prev_hash = hash de la dernière entrée (bloque aussi
-- INSERT OR REPLACE, avec recursive_triggers = ON à l'ouverture).
CREATE TRIGGER signature_log_chain BEFORE INSERT ON signature_log
  WHEN NEW.seq IS NOT (SELECT coalesce(max(seq), 0) + 1 FROM signature_log)
    OR NEW.prev_hash IS NOT coalesce((SELECT hash FROM signature_log ORDER BY seq DESC LIMIT 1),
                                     '0000000000000000000000000000000000000000000000000000000000000000')
  BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TABLE rate_window (key_id TEXT NOT NULL, minute INTEGER NOT NULL, count INTEGER NOT NULL,
  PRIMARY KEY (key_id, minute));
-- Témoin de clé maîtresse (migration 0002, ADR-0018) : valeur fixe scellée avec la clé maîtresse du
-- signataire ; au démarrage, une clé maîtresse qui ne la déchiffre pas est refusée avant toute écriture.
CREATE TABLE master_key_check (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  sealed     BLOB NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TRIGGER master_key_check_no_update BEFORE UPDATE ON master_key_check BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER master_key_check_no_delete BEFORE DELETE ON master_key_check BEGIN SELECT RAISE(ABORT, 'append-only'); END;
```

## Notes

- Les noms de dépôts et de canaux servent dans des URL et des chemins publiés : la contrainte SQL
  est une seconde barrière, la validation zod (même regex `^[a-z0-9][a-z0-9.-]*$` sans `..`)
  reste la première.
- La purge d'audit (rétention) est la **seule** suppression autorisée. Elle ne crée aucun point de
  contrôle : le signataire refuse tout point de contrôle dont le numéro recule. Elle s'appuie sur le
  dernier point de contrôle déjà signé par la clé d'audit dédiée et ne supprime que des entrées qu'il
  couvre, de la plus ancienne vers la plus récente (0002_audit_chain l'impose : entrée la plus ancienne
  seulement, numéro au plus égal à celui du dernier point de contrôle). La base n'impose que cela : elle
  accepterait un arrêt entre deux points de contrôle. C'est le service de purge (M8) qui s'arrête
  exactement au numéro d'un point de contrôle existant, après avoir vérifié la signature de ce point de
  contrôle avant toute suppression : le `prev_hash` de la première entrée restante égale alors le hachage
  de ce point de contrôle, ancre de la vérification. La fin de la chaîne ne se tronque jamais. Les points de contrôle
  ne sont jamais purgés ; si toute la chaîne est purgée, c'est que le dernier point de contrôle couvrait
  la tête, et l'entrée suivante reprend après lui sans réutiliser de numéro.
- `download_stat` est alimenté par `src/modules/stats/` : journaux d'accès JSON envoyés par nginx en syslog
  UDP (ADR-0008), filtrés (sources autorisées, statut 200/206, chemins de paquets uniquement),
  agrégés en mémoire et écrits toutes les 60 s. Facultatif : vide si nginx n'envoie rien.
- `generation.state = 'purged'` : génération ramassée, ou retirée pour sécurité parce qu'elle publiait un
  paquet retiré (docs/04 §5, ADR-0003). Elle n'est plus envoyée, basculée, renvoyée ni réactivée, et un
  `snapshot` qui l'épingle est purgé avec elle : l'état du snapshot se déduit de celui de sa génération,
  sans colonne propre. Au ramassage, elle ne retient plus que les fichiers de ses paquets encore
  `approved` (jamais celui d'un paquet retiré). L'option de retrait d'un dépôt (`on_rematch`) vit dans le
  document de politique (`policy.document`, `overrides.repos.<dépôt>`), pas dans `repository`.
- `repository.require_auth` et `repo_credential` pilotent ce que l'application publie dans
  `private/` sur les cibles (htpasswd, marqueur public) ; nginx applique (ADR-0008).
- Les champs `*_enc` sont chiffrés par `src/infra/crypto/seal.ts` (AES-256-GCM, AAD = nom de table +
  colonne + clé primaire, pour empêcher le déplacement d'un chiffré vers une autre ligne).
