#!/usr/bin/env bash
# Generate self-signed receiver and sender certificates for mutual TLS (trust anchors = peer cert files).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="${ROOT}/approach-a-mtls/certs"
mkdir -p "${CERT_DIR}"
cd "${CERT_DIR}"

DAYS=825
RSA_BITS=3072

make_ext() {
  local cn="$1"
  cat >openssl.cnf <<EOF
[req]
distinguished_name = req_distinguished_name
prompt = no
x509_extensions = v3_req

[req_distinguished_name]
CN = ${cn}

[v3_req]
subjectAltName = @alt_names
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth

[alt_names]
DNS.1 = localhost
IP.1 = 127.0.0.1
EOF
}

echo "Generating receiver key + self-signed certificate..."
make_ext "cmpe272-receiver"
openssl genrsa -out receiver.key "${RSA_BITS}" >/dev/null 2>&1
openssl req -new -x509 -key receiver.key -out receiver.crt -days "${DAYS}" -config openssl.cnf -extensions v3_req

echo "Generating sender key + self-signed certificate..."
make_ext "cmpe272-sender"
openssl genrsa -out sender.key "${RSA_BITS}" >/dev/null 2>&1
openssl req -new -x509 -key sender.key -out sender.crt -days "${DAYS}" -config openssl.cnf -extensions v3_req

chmod 600 receiver.key sender.key
chmod 644 receiver.crt sender.crt
rm -f openssl.cnf

echo "Done. Files in ${CERT_DIR}:"
ls -la receiver.crt receiver.key sender.crt sender.key
