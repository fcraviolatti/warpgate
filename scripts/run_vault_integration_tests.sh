#!/usr/bin/env bash
# Runs warpgate-vault integration tests against a real Vault dev server in Docker.
#
# Usage:
#   ./scripts/run_vault_integration_tests.sh
#
# Requirements: docker, cargo, vault CLI (or curl)
set -euo pipefail

VAULT_CONTAINER="warpgate-vault-test-$$"
VAULT_PORT=8210   # use a non-default port to avoid conflicts
VAULT_ADDR="http://127.0.0.1:${VAULT_PORT}"
VAULT_TOKEN="root"
VAULT_MOUNT="ssh-test"
VAULT_ROLE="test-role"

cleanup() {
    echo "→ Stopping Vault container..."
    docker rm -f "${VAULT_CONTAINER}" 2>/dev/null || true
}
trap cleanup EXIT

# ── Start Vault ──────────────────────────────────────────────────────────────
echo "→ Starting Vault dev server (container: ${VAULT_CONTAINER})..."
docker run -d \
    --name "${VAULT_CONTAINER}" \
    -p "${VAULT_PORT}:8200" \
    -e "VAULT_DEV_ROOT_TOKEN_ID=${VAULT_TOKEN}" \
    -e "VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200" \
    hashicorp/vault:1.17 \
    server -dev

# ── Wait for Vault to be ready ────────────────────────────────────────────────
echo "→ Waiting for Vault to become healthy..."
MAX_WAIT=30
for i in $(seq 1 ${MAX_WAIT}); do
    if curl -sf "${VAULT_ADDR}/v1/sys/health" >/dev/null 2>&1; then
        echo "   Vault is up (${i}s)"
        break
    fi
    if [ "${i}" -eq "${MAX_WAIT}" ]; then
        echo "ERROR: Vault did not start within ${MAX_WAIT}s"
        docker logs "${VAULT_CONTAINER}"
        exit 1
    fi
    sleep 1
done

# ── Configure SSH secrets engine ─────────────────────────────────────────────
echo "→ Configuring SSH secrets engine..."

vault_api() {
    local method="$1" path="$2"
    shift 2
    curl -sf \
        -X "${method}" \
        -H "X-Vault-Token: ${VAULT_TOKEN}" \
        "${@}" \
        "${VAULT_ADDR}/${path}"
}

# Enable SSH secrets engine at ssh-test/
vault_api POST v1/sys/mounts/"${VAULT_MOUNT}" \
    -H "Content-Type: application/json" \
    -d '{"type":"ssh"}' >/dev/null

# Generate CA
vault_api POST v1/"${VAULT_MOUNT}"/config/ca \
    -H "Content-Type: application/json" \
    -d '{"generate_signing_key":true}' >/dev/null

# Create role
vault_api POST v1/"${VAULT_MOUNT}"/roles/"${VAULT_ROLE}" \
    -H "Content-Type: application/json" \
    -d '{
        "key_type": "ca",
        "allowed_users": "ubuntu,root,test-user",
        "ttl": "4h",
        "max_ttl": "24h",
        "allow_user_certificates": true,
        "allowed_extensions": "permit-pty",
        "default_extensions": {"permit-pty": ""}
    }' >/dev/null

echo "   SSH secrets engine configured."

# ── Run tests ─────────────────────────────────────────────────────────────────
echo "→ Running integration tests..."
VAULT_ADDR="${VAULT_ADDR}" \
VAULT_TOKEN="${VAULT_TOKEN}" \
VAULT_MOUNT="${VAULT_MOUNT}" \
VAULT_ROLE="${VAULT_ROLE}" \
cargo test \
    -p warpgate-vault \
    --test vault_integration \
    -- --test-threads=4 --nocapture

echo ""
echo "✓ All integration tests passed."
