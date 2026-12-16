#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Auth0 Security as Code Deployment Script
# Runs `auth0-deploy-cli` against `infra/auth0/tenant.yaml` and then
# declaratively reconciles test users, RBAC role bindings, and DB connections.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
ENV_FILE="${REPO_ROOT}/.env"
TENANT_YAML="${SCRIPT_DIR}/tenant.yaml"
TMP_CONFIG="${SCRIPT_DIR}/config.local.json"

cleanup() {
  if [[ -f "${TMP_CONFIG}" ]]; then
    rm -f "${TMP_CONFIG}"
  fi
}
trap cleanup EXIT

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "[auth0-deploy] ERROR: Missing .env file at ${ENV_FILE}. Copy .env.example and populate credentials." >&2
  exit 1
fi

# Safely load .env key=value lines (strip CR for Windows CRLF compatibility)
while IFS= read -r line || [[ -n "$line" ]]; do
  line="${line%$'\r'}"
  [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
  if [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
    key="${BASH_REMATCH[1]}"
    val="${BASH_REMATCH[2]}"
    export "${key}=${val}"
  fi
done < "${ENV_FILE}"

required_vars=(
  "AUTH0_DOMAIN"
  "AUTH0_DEPLOY_CLIENT_ID"
  "AUTH0_DEPLOY_CLIENT_SECRET"
  "AUTH0_AUDIENCE"
)

for var_name in "${required_vars[@]}"; do
  if [[ -z "${!var_name:-}" ]]; then
    echo "[auth0-deploy] ERROR: Required environment variable ${var_name} is not set in .env." >&2
    exit 1
  fi
done

echo "[auth0-deploy] Generating ephemeral Auth0 Deploy CLI config for tenant: ${AUTH0_DOMAIN}"

node -e "
const fs = require('fs');
const cfg = {
  AUTH0_DOMAIN: process.env.AUTH0_DOMAIN,
  AUTH0_CLIENT_ID: process.env.AUTH0_DEPLOY_CLIENT_ID,
  AUTH0_CLIENT_SECRET: process.env.AUTH0_DEPLOY_CLIENT_SECRET,
  AUTH0_ALLOW_DELETE: false,
  AUTH0_KEYWORD_REPLACE_MAPPINGS: {
    API_AUDIENCE: process.env.AUTH0_AUDIENCE
  }
};
fs.writeFileSync(process.argv[1], JSON.stringify(cfg, null, 2), 'utf8');
" "${TMP_CONFIG}"

echo "[auth0-deploy] Importing declarative tenant configuration from infra/auth0/tenant.yaml..."
# Unset AUTH0_AUDIENCE for a0deploy so it targets the Auth0 Management API (/api/v2/)
# instead of our custom Resource Server identifier.
env -u AUTH0_AUDIENCE node "${REPO_ROOT}/node_modules/auth0-deploy-cli/lib/index.js" import \
  --config_file "${TMP_CONFIG}" \
  --input_file "${TENANT_YAML}"

echo "[auth0-deploy] Reconciling declarative test users, RBAC bindings, and verifying deployment..."
node "${SCRIPT_DIR}/provision-users.js"

echo "[auth0-deploy] Deployment complete!"
