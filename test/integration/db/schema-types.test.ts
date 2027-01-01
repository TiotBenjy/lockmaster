import { afterEach, beforeEach, describe, expect, expectTypeOf, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import type { Database } from '#db/schema.js';

// Les types Kysely (src/infra/db/schema.ts) suivent le SQL des migrations. La liste ci-dessous est liée
// aux types par le compilateur (`pnpm check`) : une table ou une colonne inconnue des types est
// refusée par `satisfies`, une colonne des types absente de la liste par `expectTypeOf`. Le test
// compare ensuite la liste aux colonnes réelles de la base, après toutes les migrations : une
// migration qui ajoute, retire ou renomme une colonne sans toucher aux types le fait échouer.

type DeclaredColumns = { [T in keyof Database]: readonly (keyof Database[T])[] };

const DECLARED = {
  artifact: ['sha256', 'sha512', 'sha1', 'md5', 'size', 'format', 'created_at', 'derived_from'],
  repository: [
    'id',
    'name',
    'format',
    'distro',
    'codename',
    'components',
    'sign_mode',
    'signing_key_id',
    'require_auth',
    'allowed_names',
    'origin_label',
    'policy_id',
    'created_at',
  ],
  repo_arch: ['repo_id', 'arch'],
  channel: ['id', 'repo_id', 'name', 'promote_from', 'approval_required', 'retain_versions', 'current_generation'],
  package_version: [
    'id',
    'repo_id',
    'artifact',
    'name',
    'version',
    'arch',
    'source_name',
    'source_version',
    'metadata',
    'files',
    'state',
    'origin',
    'upstream_source_id',
    'uploaded_by',
    'created_at',
    'updated_at',
    'rejection',
    'validation_started_at',
  ],
  package_relation: ['package_id', 'kind', 'alt_group', 'name', 'op', 'version'],
  channel_entry: ['channel_id', 'package_id', 'added_at', 'added_by'],
  scan_run: [
    'id',
    'package_id',
    'scanner',
    'scanner_version',
    'db_version',
    'status',
    'summary',
    'started_at',
    'finished_at',
  ],
  finding: [
    'id',
    'scan_run_id',
    'package_id',
    'vuln_id',
    'severity',
    'cvss',
    'epss',
    'epss_percentile',
    'in_kev',
    'fix_state',
    'fix_versions',
    'first_seen',
  ],
  decision: ['id', 'package_id', 'verdict', 'source', 'rule_id', 'actor', 'reason', 'created_at'],
  waiver: ['id', 'vuln_id', 'package_name', 'repo_id', 'reason', 'created_by', 'expires_at', 'revoked_at'],
  policy: ['id', 'name', 'document', 'version', 'updated_at', 'updated_by'],
  kev: ['cve_id', 'date_added', 'due_date', 'ransomware'],
  epss: ['cve_id', 'score', 'percentile'],
  feed_state: ['name', 'version', 'fetched_at', 'sha256'],
  generation: [
    'channel_id',
    'number',
    'created_at',
    'key_fingerprint',
    'package_count',
    'manifest_sha256',
    'state',
    'files_sha256',
  ],
  generation_entry: ['channel_id', 'number', 'path', 'artifact'],
  snapshot: ['id', 'channel_id', 'number', 'name', 'created_by', 'created_at'],
  target_generation: ['target', 'channel_id', 'number', 'state', 'pushed_at', 'activated_at', 'verified_at', 'error'],
  target_file: ['target', 'path', 'artifact', 'pushed_at'],
  signing_key: ['id', 'kind', 'purpose', 'repo_id', 'fingerprint', 'public_key', 'state', 'created_at', 'expires_at'],
  promotion_request: [
    'id',
    'package_id',
    'from_channel',
    'to_channel',
    'requested_by',
    'requested_at',
    'state',
    'decided_by',
    'decided_at',
    'reason',
  ],
  upstream_source: [
    'id',
    'name',
    'format',
    'base_url',
    'suites',
    'archs',
    'trusted_keys',
    'target_repo_id',
    'mirror_filter',
    'mirror_schedule',
    'index_etag',
    'index_sha256',
    'index_fetched_at',
    'enabled',
  ],
  upstream_package: ['source_id', 'name', 'version', 'arch', 'location', 'size', 'sha256', 'relations', 'summary'],
  account: [
    'id',
    'username',
    'display_name',
    'email',
    'password_hash',
    'auth_source',
    'directory_connector',
    'directory_subject',
    'totp_secret_enc',
    'totp_enabled',
    'totp_last_step',
    'failed_logins',
    'locked_until',
    'disabled',
    'created_at',
    'last_login_at',
    'directory_synced_at',
    'elevated_at',
    'created_by',
    'disabled_by_host',
  ],
  recovery_code: ['user_id', 'code_hash', 'used_at'],
  local_group: ['id', 'name', 'description', 'break_glass', 'created_at'],
  local_group_member: ['group_id', 'account_id', 'added_by', 'added_at'],
  directory_group: ['id', 'connector', 'external_id', 'display_name'],
  account_directory_group: ['account_id', 'directory_group_id', 'synced_at'],
  group_role: [
    'id',
    'group_kind',
    'local_group_id',
    'directory_group_id',
    'role',
    'repo_id',
    'created_by',
    'created_at',
  ],
  session: [
    'id_hash',
    'user_id',
    'csrf_token',
    'mfa_passed',
    'mfa_method',
    'created_at',
    'last_seen_at',
    'expires_at',
    'ip',
    'user_agent',
  ],
  api_token: [
    'id',
    'token_hash',
    'prefix',
    'name',
    'user_id',
    'scopes',
    'created_at',
    'expires_at',
    'last_used_at',
    'revoked_at',
  ],
  repo_credential: [
    'id',
    'repo_id',
    'username',
    'secret_hash',
    'label',
    'purpose',
    'secret_enc',
    'created_at',
    'expires_at',
    'revoked_at',
  ],
  password_reset: ['token_hash', 'user_id', 'expires_at', 'used_at'],
  audit_event: ['seq', 'at', 'actor', 'ip', 'action', 'target', 'details', 'prev_hash', 'hash'],
  audit_checkpoint: ['seq', 'hash', 'signature', 'at', 'key_id'],
  job: [
    'id',
    'kind',
    'payload',
    'state',
    'attempts',
    'run_after',
    'started_at',
    'finished_at',
    'error',
    'created_by',
    'dedupe_key',
  ],
  job_event: ['job_id', 'seq', 'at', 'level', 'message', 'progress'],
  setting: ['key', 'value', 'updated_at', 'updated_by'],
  notification_channel: ['id', 'kind', 'name', 'config_enc', 'events', 'enabled'],
  download_stat: ['day', 'repo_id', 'package_name', 'arch', 'count', 'bytes'],
  policy_match: ['scan_run_id', 'rule_id', 'vuln_id', 'verdict', 'certain'],
  rematch_escalation: ['package_id', 'verdict', 'unaccepted', 'escalated_at'],
  rematch_failure: ['package_id', 'code', 'failed_at'],
  rematch_retirement: ['package_id', 'retired_at'],
  package_resignature: [
    'package_id',
    'original',
    'candidate',
    'resigned',
    'key_fingerprint',
    'requested_by',
    'requested_at',
    'completed_at',
    'last_error',
    'failures',
  ],
  package_index_cost: ['package_id', 'kind', 'cost'],
  account_controller: ['seq', 'account_id', 'admin_id', 'reason', 'at'],
  access_request: [
    'id',
    'change',
    'summary',
    'state_digest',
    'mode',
    'requested_by',
    'requested_at',
    'apply_after',
    'expires_at',
    'state',
    'decided_by',
    'decided_at',
    'reason',
  ],
} as const satisfies DeclaredColumns;

/** Colonnes des types absentes de la liste : doit rester vide (vérifié par `pnpm check`). */
type MissingColumns = {
  [T in keyof Database]: Exclude<keyof Database[T], (typeof DECLARED)[T][number]>;
}[keyof Database];

/** Tables ordinaires que les types ne décrivent pas, avec leur raison. */
const NOT_TYPED: Record<string, string> = {
  schema_migration: 'suivi des migrations, propre au moteur (src/infra/system/sqlite-migrations.ts)',
};

const NOW = 1_800_000_000_000;
let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, NOW);
});
afterEach(() => db.close());

/** Tables ordinaires de la base (ni virtuelles, ni tables internes de FTS5 ou de SQLite). */
function ordinaryTables(): string[] {
  const rows = db
    .prepare("SELECT name FROM pragma_table_list WHERE schema = 'main' AND type = 'table'")
    .all() as Array<{
    name: string;
  }>;
  return rows.map((row) => row.name).filter((name) => !name.startsWith('sqlite_'));
}

function actualColumns(table: string): string[] {
  const rows = db.prepare('SELECT name FROM pragma_table_info(?)').all(table) as Array<{ name: string }>;
  return rows.map((row) => row.name).sort();
}

describe('types Kysely et schéma SQL', () => {
  it('la liste couvre toutes les colonnes des types', () => {
    expectTypeOf<MissingColumns>().toEqualTypeOf<never>();
  });

  it('les tables de la base sont celles des types', () => {
    const tables = ordinaryTables();
    for (const table of Object.keys(NOT_TYPED)) expect(tables).toContain(table);
    const typed = tables.filter((table) => !(table in NOT_TYPED)).sort();
    expect(typed).toEqual(Object.keys(DECLARED).sort());
  });

  it.each(Object.entries(DECLARED))('colonnes de %s identiques à celles des types', (table, columns) => {
    expect(actualColumns(table)).toEqual([...columns].sort());
  });
});
