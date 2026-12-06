#!/usr/bin/env bash
# Static and dry-run checks for the conservative operational wrappers.

set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

assert_contains() {
  local file="$1" text="$2"
  local content
  content="$(<"$file")"
  [[ "$content" == *"$text"* ]] || fail "$file must contain: $text"
}

assert_not_contains() {
  local file="$1" text="$2"
  local content
  content="$(<"$file")"
  [[ "$content" != *"$text"* ]] || fail "$file must not contain: $text"
}

for script in lib.sh backup.sh restore.sh forward-upgrade.sh; do
  bash -n "$SCRIPT_DIR/$script"
done

backup_dry_run="$(SYNAPSE_TEST_DSN=placeholder "$SCRIPT_DIR/backup.sh" --backup-dir /tmp/synapse-backup-static-test --pg-dsn-env SYNAPSE_TEST_DSN --object-source s3://test-bucket/evidence)"
[[ "$backup_dry_run" == *'dry run:'* ]] || fail 'backup default must be a dry run'
restore_dry_run="$(SYNAPSE_TEST_DSN=placeholder "$SCRIPT_DIR/restore.sh" --backup-dir /tmp/synapse-backup-static-test --target-pg-dsn-env SYNAPSE_TEST_DSN --object-target s3://test-bucket-restore --verifier /tmp/synapse-verify-restore --expected-state /tmp/synapse-expected-state.json)"
[[ "$restore_dry_run" == *'synapse-verify-restore'* ]] || fail 'restore dry run must state that verification is required'
[[ "$restore_dry_run" == *'dry run:'* ]] || fail 'restore default must be a dry run'
upgrade_dry_run="$(SYNAPSE_TEST_DSN=placeholder "$SCRIPT_DIR/forward-upgrade.sh" --backup-dir /tmp/synapse-backup-static-test --baseline-migrator /tmp/synapse-migrate-v0.1.8 --baseline-expected-sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --current-migrator /tmp/synapse-migrate-current --current-expected-sha256 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb --runtime-pg-dsn-env SYNAPSE_TEST_DSN --migration-pg-dsn-env SYNAPSE_TEST_DSN --halt-writer-pg-dsn-env SYNAPSE_TEST_DSN)"
[[ "$upgrade_dry_run" == *'dry run:'* ]] || fail 'upgrade default must be a dry run'

# The current synapse-api connects as the response halt writer at startup, and synapse-migrate grants
# that role only when it receives SYNAPSE_DB_HALT_WRITER_DSN (#1807, #1816). The wrapper refuses to run
# without the halt-writer DSN, and its execute path hands the migrator all three DSNs. A stub migrator
# records the environment it receives.
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
if SYNAPSE_TEST_DSN=placeholder "$SCRIPT_DIR/forward-upgrade.sh" --backup-dir /tmp/synapse-backup-static-test --baseline-migrator /tmp/synapse-migrate-v0.1.8 --baseline-expected-sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --current-migrator /tmp/synapse-migrate-current --current-expected-sha256 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb --runtime-pg-dsn-env SYNAPSE_TEST_DSN --migration-pg-dsn-env SYNAPSE_TEST_DSN >/dev/null 2>"$work/missing-halt.err"; then
  fail 'forward upgrade must refuse to run without --halt-writer-pg-dsn-env'
fi
assert_contains "$work/missing-halt.err" '--halt-writer-pg-dsn-env is required'

mkdir -p "$work/backup/objects"
printf 'baseline dump\n' >"$work/backup/database.dump"
(cd -- "$work/backup" && sha256sum database.dump >MANIFEST.sha256)
printf '%s\n' '#!/usr/bin/env bash' 'exit 0' >"$work/baseline-migrate"
cat >"$work/current-migrate" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "SYNAPSE_ENV=${SYNAPSE_ENV-}" "SYNAPSE_DB_DSN=${SYNAPSE_DB_DSN-}" \
  "SYNAPSE_DB_MIGRATION_DSN=${SYNAPSE_DB_MIGRATION_DSN-}" "SYNAPSE_DB_HALT_WRITER_DSN=${SYNAPSE_DB_HALT_WRITER_DSN-}" \
  "SYNAPSE_DB_AUTO_MIGRATE=${SYNAPSE_DB_AUTO_MIGRATE-}" >"$FORWARD_UPGRADE_TEST_RECORD"
STUB
chmod +x "$work/baseline-migrate" "$work/current-migrate"
baseline_sha256="$(sha256sum -- "$work/baseline-migrate")"
current_sha256="$(sha256sum -- "$work/current-migrate")"
# env -u keeps a DSN exported by the caller from reaching the stub unless the wrapper passes it.
env -u SYNAPSE_ENV -u SYNAPSE_DB_DSN -u SYNAPSE_DB_MIGRATION_DSN -u SYNAPSE_DB_HALT_WRITER_DSN -u SYNAPSE_DB_AUTO_MIGRATE \
  TEST_RUNTIME_DSN='postgres://synapse_app@db.internal/synapse' \
  TEST_MIGRATION_DSN='postgres://synapse_admin@db.internal/synapse' \
  TEST_HALT_WRITER_DSN='postgres://synapse_halt@db.internal/synapse' \
  FORWARD_UPGRADE_TEST_RECORD="$work/migrator.env" \
  "$SCRIPT_DIR/forward-upgrade.sh" --backup-dir "$work/backup" \
  --baseline-migrator "$work/baseline-migrate" --baseline-expected-sha256 "${baseline_sha256%% *}" \
  --current-migrator "$work/current-migrate" --current-expected-sha256 "${current_sha256%% *}" \
  --runtime-pg-dsn-env TEST_RUNTIME_DSN --migration-pg-dsn-env TEST_MIGRATION_DSN --halt-writer-pg-dsn-env TEST_HALT_WRITER_DSN \
  --quiesced-confirmation UPGRADE-QUIESCED --baseline-confirmation BASELINE-V0.1.8-VERIFIED \
  --forward-upgrade-confirmation UPGRADE-FROM-V0.1.8-TO-CURRENT --execute >"$work/execute.out" 2>&1 ||
  fail "forward upgrade with a stub migrator failed: $(<"$work/execute.out")"
expected_env='SYNAPSE_ENV=production
SYNAPSE_DB_DSN=postgres://synapse_app@db.internal/synapse
SYNAPSE_DB_MIGRATION_DSN=postgres://synapse_admin@db.internal/synapse
SYNAPSE_DB_HALT_WRITER_DSN=postgres://synapse_halt@db.internal/synapse
SYNAPSE_DB_AUTO_MIGRATE=false'
[[ "$(<"$work/migrator.env")" == "$expected_env" ]] ||
  fail "forward upgrade must hand the migrator the runtime, migration and halt-writer DSNs; it received: $(<"$work/migrator.env")"

# An object location is an s3:// URI. A MinIO `mc` alias reference is refused rather than passed on.
if SYNAPSE_TEST_DSN=placeholder "$SCRIPT_DIR/backup.sh" --backup-dir /tmp/synapse-backup-static-test --pg-dsn-env SYNAPSE_TEST_DSN --object-source test-alias/test-bucket >/dev/null 2>&1; then
  fail 'backup must refuse an object source that is not an s3:// URI'
fi
if SYNAPSE_TEST_DSN=placeholder "$SCRIPT_DIR/restore.sh" --backup-dir /tmp/synapse-backup-static-test --target-pg-dsn-env SYNAPSE_TEST_DSN --object-target test-alias/test-bucket --verifier /tmp/synapse-verify-restore --expected-state /tmp/synapse-expected-state.json >/dev/null 2>&1; then
  fail 'restore must refuse an object target that is not an s3:// URI'
fi

for script in backup.sh restore.sh forward-upgrade.sh; do
  assert_contains "$SCRIPT_DIR/$script" '--execute'
done
assert_contains "$SCRIPT_DIR/backup.sh" 'BACKUP-QUIESCED'
assert_contains "$SCRIPT_DIR/restore.sh" 'RESTORE-TO-FRESH-ISOLATED-TARGET'
assert_contains "$SCRIPT_DIR/forward-upgrade.sh" 'UPGRADE-QUIESCED'
assert_contains "$SCRIPT_DIR/forward-upgrade.sh" 'BASELINE-V0.1.8-VERIFIED'
assert_contains "$SCRIPT_DIR/forward-upgrade.sh" 'UPGRADE-FROM-V0.1.8-TO-CURRENT'
assert_contains "$SCRIPT_DIR/forward-upgrade.sh" 'verify_artifact_sha256'
assert_contains "$SCRIPT_DIR/forward-upgrade.sh" 'SYNAPSE_ENV=production'
assert_contains "$SCRIPT_DIR/restore.sh" 'synapse-verify-restore'
assert_contains "$SCRIPT_DIR/restore.sh" '--expected-state'
assert_contains "$SCRIPT_DIR/forward-upgrade.sh" '"$current_migrator"'
assert_not_contains "$SCRIPT_DIR/forward-upgrade.sh" 'UPGRADE-TO-0.1.8'
assert_contains "$SCRIPT_DIR/lib.sh" 'sha256sum --check --strict MANIFEST.sha256'
# The MinIO client is archived upstream (#1805). Objects move with the maintained AWS CLI v2, and
# never with --delete, which would remove target-only objects.
for script in lib.sh backup.sh restore.sh forward-upgrade.sh; do
  if grep -Eq '(^|[^[:alnum:]_-])mc[[:space:]]' "$SCRIPT_DIR/$script"; then
    fail "$script must not call the archived MinIO client mc"
  fi
  assert_not_contains "$SCRIPT_DIR/$script" '--delete'
done
assert_contains "$SCRIPT_DIR/backup.sh" 'aws s3 sync --no-progress --only-show-errors "$object_source" "$backup_dir/objects"'
assert_contains "$SCRIPT_DIR/restore.sh" 'aws s3 sync --no-progress --only-show-errors "$backup_dir/objects" "$object_target"'
assert_contains "$SCRIPT_DIR/restore.sh" 'list-objects-v2'
assert_not_contains "$SCRIPT_DIR/restore.sh" 'pg_restore --clean'
assert_not_contains "$SCRIPT_DIR/restore.sh" 'pg_restore --create'
assert_not_contains "$SCRIPT_DIR/forward-upgrade.sh" ' --down'

printf '%s\n' 'operational script static tests passed'
