#!/usr/bin/env bash
# Generates a self-signed development PKI for the Chronos V3 swarm (NFR-25, `make certs`).
#
#   certs/ca.pem           — local root CA (trusted by MetaCore and Worker)
#   certs/metacore.{pem,key}  — server certificate (SAN: metacore, localhost, 127.0.0.1, ::1)
#   certs/worker-N.{pem,key}  — worker client certificates (CN = worker designation, NFR-3)
#   certs/operator.{pem,key}  — operator certificate (CN = metacore-ops) for EnqueueTask / CLI
#
# These certificates are for LOCAL DEVELOPMENT ONLY.
# Production must use certificates issued by the operator's own CA (see docs/security.md).
set -euo pipefail

CERT_DIR="${CERT_DIR:-certs}"
CERT_DAYS="${CERT_DAYS:-365}"
SERVER_CN="${SERVER_CN:-metacore}"
OPERATOR_CN="${OPERATOR_CN:-metacore-ops}"
WORKERS="${WORKERS:-worker-1 worker-2}"

mkdir -p "${CERT_DIR}"
cd "${CERT_DIR}"

gen_key_req() { # cn outfile
    openssl req -new -newkey rsa:2048 -nodes -keyout "$2.key" -out "$2.csr" \
        -subj "/CN=${1}/O=ChronosV3 Dev" >/dev/null 2>&1
}

if [[ ! -f ca.pem ]]; then
    openssl genrsa -out ca.key 2048 >/dev/null 2>&1
    openssl req -new -x509 -days "${CERT_DAYS}" -key ca.key -out ca.pem \
        -subj "/CN=Chronos V3 Dev CA/O=ChronosV3 Dev" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
    echo "[certs] root CA created (certs/ca.pem)"
else
    echo "[certs] root CA already present, reusing (certs/ca.pem)"
fi

# --- Server certificate: MetaCore gRPC endpoint --------------------------------
if [[ ! -f "${SERVER_CN}.pem" ]]; then
    gen_key_req "${SERVER_CN}" "${SERVER_CN}"
    cat > "${SERVER_CN}.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:${SERVER_CN},DNS:localhost,IP:127.0.0.1,IP:::1
EOF
    openssl x509 -req -days "${CERT_DAYS}" -in "${SERVER_CN}.csr" -CA ca.pem -CAkey ca.key \
        -CAcreateserial -out "${SERVER_CN}.pem" -extfile "${SERVER_CN}.ext" >/dev/null 2>&1
    rm -f "${SERVER_CN}.csr" "${SERVER_CN}.ext"
    echo "[certs] server certificate created (certs/${SERVER_CN}.pem, CN=${SERVER_CN})"
fi

# --- Worker certificates: client identity (CN = designation) that also serves the
# relay endpoint — hence SANs for the worker hostname and dual EKU.
issue_worker() { # cn outfile
    if [[ -f "$2.pem" ]]; then
        echo "[certs] worker certificate already present (certs/$2.pem)"
        return
    fi
    gen_key_req "$1" "$2"
    cat > "$2.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:$1,DNS:localhost,IP:127.0.0.1
EOF
    openssl x509 -req -days "${CERT_DAYS}" -in "$2.csr" -CA ca.pem -CAkey ca.key \
        -CAcreateserial -out "$2.pem" -extfile "$2.ext" >/dev/null 2>&1
    rm -f "$2.csr" "$2.ext"
    echo "[certs] worker certificate created (certs/$2.pem, CN=$1)"
}

# --- Operator certificate (task submission) ------------------------------------
issue_client() { # cn outfile
    if [[ -f "$2.pem" ]]; then
        echo "[certs] client certificate already present (certs/$2.pem)"
        return
    fi
    gen_key_req "$1" "$2"
    cat > "$2.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
EOF
    openssl x509 -req -days "${CERT_DAYS}" -in "$2.csr" -CA ca.pem -CAkey ca.key \
        -CAcreateserial -out "$2.pem" -extfile "$2.ext" >/dev/null 2>&1
    rm -f "$2.csr" "$2.ext"
    echo "[certs] client certificate created (certs/$2.pem, CN=$1)"
}

for worker in ${WORKERS}; do
    issue_worker "${worker}" "${worker}"
done
issue_client "${OPERATOR_CN}" operator

echo "[certs] development PKI is ready in ${CERT_DIR}/"
echo "[certs] NOTE: development-only certificates. Never use in production."
