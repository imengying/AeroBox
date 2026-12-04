#!/usr/bin/env bash
# Test-only P-256 chain. Runtime tests read DER; OpenSSL is only for regeneration.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
fixture_dir="$(mktemp -d)"
trap 'rm -rf -- "$fixture_dir"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$fixture_dir/ca.key" -out "$fixture_dir/ca.pem" -days 36500 \
  -subj '/CN=AeroBox test-only P256 CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign'
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$fixture_dir/leaf.key" -out "$fixture_dir/leaf.csr" -subj '/CN=localhost'
cat > "$fixture_dir/extensions" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost
EOF
openssl x509 -req -in "$fixture_dir/leaf.csr" -CA "$fixture_dir/ca.pem" \
  -CAkey "$fixture_dir/ca.key" -set_serial 2 -days 36500 \
  -extfile "$fixture_dir/extensions" -outform DER -out leaf.der
openssl x509 -in "$fixture_dir/ca.pem" -outform DER -out ca.der
openssl pkcs8 -topk8 -nocrypt -in "$fixture_dir/leaf.key" -outform DER -out key.der
