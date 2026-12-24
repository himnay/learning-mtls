#!/usr/bin/env bash
#
# Regenerates Keycloak's TLS material for its mTLS port (RFC 8705), signed by the shared demo CA.
#
#   keycloak/tls/keycloak-keystore.p12   server identity for https://localhost:8543 (key + cert + CA chain)
#   keycloak/tls/truststore.p12          demo root CA — validates the client certificates sent to the
#                                        token endpoint (tls_client_auth, certificate-bound tokens)
#
# docker-compose.yml mounts keycloak/tls into the container. The CA (ca.crt / ca.key) lives in
# <repo>/certs/out and is shared with the services' generate-certs.sh scripts. This script never
# creates a CA: a Keycloak certificate from a CA the services don't trust would be useless, so run
# a service script first if certs/out has no CA.
#
# Usage (from anywhere):
#   keycloak/generate-certs.sh
#   STORE_PASSWORD=secret keycloak/generate-certs.sh   (then set KC_HTTPS_*_PASSWORD to match)
#
# Demo only — use your organisation's PKI in production and never commit ca.key.

set -Eeuo pipefail
# openssl's progress output goes to /dev/null, and its errors with it: at least say where the script stopped
trap 'echo "!! $(basename "$0") failed at line ${LINENO}" >&2' ERR

KC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${KC_DIR}/.." && pwd)"
CA_DIR="${CA_DIR:-${ROOT_DIR}/certs/out}"
TLS_DIR="${KC_DIR}/tls"
PASSWORD="${STORE_PASSWORD:-changeit}"
LEAF_DAYS=825
name=keycloak

command -v openssl >/dev/null || { echo "openssl not found" >&2; exit 1; }
command -v keytool >/dev/null || { echo "keytool not found (install a JDK)" >&2; exit 1; }

if [[ ! -f "${CA_DIR}/ca.key" || ! -f "${CA_DIR}/ca.crt" ]]; then
  echo "No demo CA in ${CA_DIR}. Run service-producer/src/main/resources/ssl/generate-certs.sh first." >&2
  exit 1
fi

mkdir -p "${TLS_DIR}"
cd "${CA_DIR}"
echo ">> Reusing shared root CA ${CA_DIR}/ca.crt"
echo ">> Leaf certificate ${name} -> ${TLS_DIR}"

# SAN: localhost for the services and curl on the host, keycloak for containers on the compose network.
# serverAuth only: Keycloak never presents this certificate as a client.
cat > "${name}.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:${name},DNS:localhost,IP:127.0.0.1
EOF

openssl req -newkey rsa:2048 -nodes -sha256 \
  -keyout "${name}.key" -out "${name}.csr" \
  -subj "/CN=${name}/O=com.org" 2>/dev/null

openssl x509 -req -sha256 -days "${LEAF_DAYS}" \
  -in "${name}.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
  -extfile "${name}.ext" -out "${name}.crt" 2>/dev/null

openssl pkcs12 -export -name "${name}" \
  -inkey "${name}.key" -in "${name}.crt" -certfile ca.crt \
  -out "${TLS_DIR}/${name}-keystore.p12" -passout "pass:${PASSWORD}"

rm -f "${name}.csr" "${name}.ext" ca.srl

echo ">> Truststore -> ${TLS_DIR}/truststore.p12"
rm -f "${TLS_DIR}/truststore.p12"
keytool -importcert -noprompt -alias mtls-demo-ca -file ca.crt \
  -keystore "${TLS_DIR}/truststore.p12" -storetype PKCS12 -storepass "${PASSWORD}" >/dev/null

# Keycloak runs as uid 1000 inside the container and must be able to read the mounted stores
chmod 644 "${TLS_DIR}/${name}-keystore.p12" "${TLS_DIR}/truststore.p12"

echo "Done. Recreate Keycloak to load them: docker compose up -d --force-recreate keycloak"
