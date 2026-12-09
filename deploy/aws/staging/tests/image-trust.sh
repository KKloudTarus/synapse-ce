#!/usr/bin/env bash
set -euo pipefail
umask 077

test_root=$(mktemp -d)
export test_root
trap 'rm -rf -- "$test_root"' EXIT
anchor="$test_root/trust/source/anchors/synapse-private-ca.pem"
bundle="$test_root/trust/extracted/pem/tls-ca-bundle.pem"
mkdir -p -- "$(dirname -- "$anchor")" "$(dirname -- "$bundle")" "$test_root/stage"
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Image trust fixture' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -keyout "$test_root/fixture.key" -out "$test_root/input.pem" 2>/dev/null
digest=$(sha256sum "$test_root/input.pem" | cut -d' ' -f1)
printf 'previous trust anchor\n' >"$test_root/original"
cp "$test_root/original" "$anchor"

# Run the component's shell template with fixture inputs, mapping the AL2023 trust store into this directory.
sed 's|/etc/pki/ca-trust/|"$test_root"/trust/|g' scripts/install-trust-anchor.sh.tftpl >"$test_root/step.sh"
aws() {
  [[ "$#" == 4 && "$1 $2 $3" == 's3 cp s3://release-fixtures/ca.pem' ]] || return 2
  cp -- "$test_root/input.pem" "$4" || return 1
  return "${copy_status:-0}"
}
update-ca-trust() {
  [[ "$1" == extract ]] || return 2
  cp "$test_root/trust/source/anchors/synapse-private-ca.pem" "$test_root/trust/extracted/pem/tls-ca-bundle.pem"
}
export -f aws update-ca-trust
run_step() {
  TMPDIR="$test_root/stage" trust_anchor_uri=s3://release-fixtures/ca.pem trust_anchor_sha256="$1" \
    bash "$test_root/step.sh" >"$test_root/log" 2>&1
}
fail() {
  cat "$test_root/log" >&2
  printf 'image trust check failed: %s\n' "$1" >&2
  exit 1
}
expect_rejected() {
  if run_step "$1"; then fail "$2 passed image validation"; fi
  cmp -s "$test_root/original" "$anchor" && [[ ! -e "$bundle" ]] || fail "$2 changed the trust store"
  [[ -z "$(ls -A -- "$test_root/stage")" ]] || fail "$2 left a staged certificate"
}

expect_rejected "$(printf '%064d' 0)" "a wrong digest"
copy_status=17 expect_rejected "$digest" "a failed download with matching bytes"
run_step "$digest" || fail "a pinned certificate failed verification"
cmp "$test_root/input.pem" "$anchor" && cmp "$anchor" "$bundle" || fail "the verified certificate was not installed"
[[ -z "$(ls -A -- "$test_root/stage")" ]] || fail "a successful install left a staged certificate"

cp "$test_root/original" "$anchor"
rm -- "$bundle"
cp "$test_root/input.pem" "$test_root/public.pem"
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=Worker leaf' \
  -keyout "$test_root/leaf.key" -out "$test_root/leaf.csr" 2>/dev/null
openssl x509 -req -days 1 -in "$test_root/leaf.csr" -CA "$test_root/public.pem" -CAkey "$test_root/fixture.key" \
  -set_serial 2 -extfile <(printf 'basicConstraints=critical,CA:FALSE\n') -out "$test_root/input.pem" 2>/dev/null
expect_rejected "$(sha256sum "$test_root/input.pem" | cut -d' ' -f1)" "an end-entity certificate signed by a trusted CA"
cat "$test_root/public.pem" "$test_root/fixture.key" >"$test_root/input.pem"
expect_rejected "$(sha256sum "$test_root/input.pem" | cut -d' ' -f1)" "a certificate bundled with its key"
cat "$test_root/public.pem" "$test_root/public.pem" >"$test_root/input.pem"
expect_rejected "$(sha256sum "$test_root/input.pem" | cut -d' ' -f1)" "multiple certificates"
printf 'malformed certificate\n' >"$test_root/input.pem"
expect_rejected "$(sha256sum "$test_root/input.pem" | cut -d' ' -f1)" "a pinned malformed certificate"
