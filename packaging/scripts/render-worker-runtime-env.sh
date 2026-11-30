#!/usr/bin/env bash
set -euo pipefail

: "${SYNAPSE_WORKER_SECRET_ID:?set SYNAPSE_WORKER_SECRET_ID}"
: "${AWS_REGION:?set AWS_REGION}"

umask 0077
payload_file=$(mktemp /etc/synapse-worker/secret.json.XXXXXX)
worker_tmp=$(mktemp /etc/synapse-worker/runtime.env.XXXXXX)
broker_tmp=$(mktemp /etc/synapse-worker/egress-broker.env.XXXXXX)
trap 'rm -f "$payload_file" "$worker_tmp" "$broker_tmp"' EXIT

aws secretsmanager get-secret-value \
    --region "$AWS_REGION" \
    --secret-id "$SYNAPSE_WORKER_SECRET_ID" \
    --query SecretString \
    --output text >"$payload_file"

package_pins=/usr/share/synapse/worker-tool-hashes
python3 - "$payload_file" "$worker_tmp" "$broker_tmp" "$package_pins" <<'PY'
import json
import os
import pathlib
import sys

required = {
    "SYNAPSE_API_TOKEN",
    "SYNAPSE_BLOB_BUCKET",
    "SYNAPSE_BLOB_ENDPOINT",
    "SYNAPSE_DB_DSN",
    "SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN",
    "SYNAPSE_EGRESS_GRANT_AUTHORITY_URL",
    "SYNAPSE_EGRESS_GRANT_PUBLIC_KEY",
    "SYNAPSE_EVIDENCE_SIGNING_SEED",
    "SYNAPSE_MEASURE_CURSOR_SECRET",
    "SYNAPSE_TOOL_HASHES",
    "SYNAPSE_VAULT_MASTER_KEY",
}
optional = {"SYNAPSE_BLOB_ACCESS_KEY", "SYNAPSE_BLOB_SECRET_KEY"}
value = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if not isinstance(value, dict):
    raise SystemExit("worker secret must be a JSON object")
missing = sorted(required - set(value))
extra = sorted(set(value) - required - optional)
static_keys = optional & set(value)
if missing or extra or (static_keys and static_keys != optional):
    raise SystemExit(f"worker secret keys mismatch: missing={missing} extra={extra} static_pair={sorted(static_keys)}")


def quote(raw):
    raw = str(raw)
    if "\n" in raw or "\r" in raw or "\x00" in raw:
        raise SystemExit("worker secret values must be single-line")
    return "'" + raw.replace("'", "'\\''") + "'"


public_key = value.pop("SYNAPSE_EGRESS_GRANT_PUBLIC_KEY")

# The host role is not secret, so it comes from bootstrap.env (the launch template user data), never from the
# secret payload. runtime.env is read after worker.env, so the role set here wins over the worker.env an
# upgrade kept. execution pairs with the control owner; all is the legacy single-tier role and keeps the
# legacy owner, which is the only owner it may run under.
role_owners = {"execution": "control", "all": "legacy"}
role = os.environ.get("SYNAPSE_WORKER_PROFILE", "").strip()
if role:
    if role not in role_owners:
        raise SystemExit(f"SYNAPSE_WORKER_PROFILE in bootstrap.env must be one of {sorted(role_owners)}")
    value["SYNAPSE_WORKER_PROFILE"] = role
    value["SYNAPSE_SINGLETON_OWNER"] = role_owners[role]

# Where worker-scan source captures go is not secret either, so it also comes from bootstrap.env. object
# writes them to the object store the API reads; local is the legacy value, which records them as not
# retained on a host. Empty leaves the setting to worker.env.
source_stores = {"local", "object"}
source_store = os.environ.get("SYNAPSE_PROJECT_SOURCE_STORE", "").strip()
if source_store:
    if source_store not in source_stores:
        raise SystemExit(f"SYNAPSE_PROJECT_SOURCE_STORE in bootstrap.env must be one of {sorted(source_stores)}")
    value["SYNAPSE_PROJECT_SOURCE_STORE"] = source_store

# Merge the package's build-time pins into SYNAPSE_TOOL_HASHES. The secret may add pins; it may not
# contradict a packaged binary's digest, and a package without its pin file is refused.
pins = {}
for pair in str(value["SYNAPSE_TOOL_HASHES"]).split(","):
    name, sep, digest = pair.strip().partition("=")
    if sep and name.strip():
        pins[name.strip()] = digest.strip().lower()
package_pins = pathlib.Path(sys.argv[4]).read_text(encoding="utf-8").splitlines()
if not any(line.startswith("/opt/synapse/synapse-sandbox-check=") for line in package_pins):
    raise SystemExit("package tool hashes do not pin /opt/synapse/synapse-sandbox-check")
for line in package_pins:
    name, sep, digest = line.strip().partition("=")
    if not sep:
        continue
    digest = digest.lower()
    if pins.get(name, digest) != digest:
        raise SystemExit(f"SYNAPSE_TOOL_HASHES contradicts the packaged digest of {name}")
    pins[name] = digest
value["SYNAPSE_TOOL_HASHES"] = ",".join(f"{name}={digest}" for name, digest in sorted(pins.items()))
worker_path = pathlib.Path(sys.argv[2])
with worker_path.open("w", encoding="utf-8", newline="\n") as output:
    for key in sorted(value):
        output.write(f"{key}={quote(value[key])}\n")
os.chmod(worker_path, 0o640)

broker_path = pathlib.Path(sys.argv[3])
with broker_path.open("w", encoding="utf-8", newline="\n") as output:
    output.write(f"SYNAPSE_EGRESS_GRANT_PUBLIC_KEY={quote(public_key)}\n")
os.chmod(broker_path, 0o600)
PY

rm -f "$payload_file"
chown root:synapse-worker "$worker_tmp"
chown root:root "$broker_tmp"
mv -f "$worker_tmp" /etc/synapse-worker/runtime.env
mv -f "$broker_tmp" /etc/synapse-worker/egress-broker.env
trap - EXIT
