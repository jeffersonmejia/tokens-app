# Distributed Tokens App — Token-Based Authentication & Security as Code

A Node.js + Express distributed cluster telemetry platform implementing multi-provider token-based authentication, strict server-side authorization (RBAC), and declarative Auth0 Infrastructure as Code (Security as Code).

## Architecture Overview

- `src/modules/` — Baseline distributed cluster nodes and audit telemetry modules (kept decoupled from authentication logic).
- `src/auth/` — Modular authentication & authorization layer:
  - `providers/` — Google OAuth 2.0 + OpenID Connect (`passport-google-oauth20`) and GitHub OAuth (`passport-github2`).
  - `services/` — Local JWT generation/decoding/validation, token revocation blacklist, and Auth0 OIDC/JWKS helpers.
  - `middleware/` — Secure session handling, local JWT verification, Auth0 RS256 JWKS verification (`express-oauth2-jwt-bearer`), and server-side RBAC/scope checks.
  - `routes/` — Authentication routes (`/auth/*`) and protected backend APIs (`/api/*`).
- `infra/auth0/` — Declarative Auth0 provisioning via `auth0-deploy-cli` (`tenant.yaml`, `deploy.sh`, and `provision-users.js`).
- `tests/` — Automated Newman security test suite (`tests/api/security.collection.json`) and Playwright E2E visual evidence capture (`tests/e2e/oauth-evidence.spec.js`).

## Quick Start

1. Install dependencies:
   ```bash
   npm install
   ```
2. Copy `.env.example` to `.env` and populate your OAuth 2.0 / Auth0 credentials (never commit `.env`).
3. Deploy Auth0 tenant configuration as code:
   ```bash
   bash infra/auth0/deploy.sh
   ```
4. Start the local server:
   ```bash
   npm start
   ```
5. Run automated security tests:
   ```bash
   npm run test:api
   npm run test:e2e
   ```
