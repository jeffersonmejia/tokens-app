# Distributed Tokens App — Token-Based Authentication & Security as Code

A Node.js + Express distributed cluster telemetry platform implementing multi-provider token-based authentication (Google OAuth 2.0 + OpenID Connect, GitHub OAuth 2.0 + REST API, Local HS256 JWT service, and Auth0 RS256 JWKS), strict server-side RBAC authorization, and declarative Auth0 Security as Code.

## Project Structure

- `src/modules/` — Baseline distributed cluster nodes and audit telemetry modules (kept decoupled from authentication internals):
  - `src/modules/nodes/nodes.service.js` & `nodes.routes.js`
  - `src/modules/audit/audit.service.js`
- `src/auth/` — Modular authentication & authorization layer:
  - `providers/` — `google.provider.js` (OAuth 2.0 + OIDC), `github.provider.js` (OAuth 2.0 + GitHub REST API `/user` & `/user/emails`), `index.js`
  - `services/` — `jwt.service.js` (HS256 issuance, Header/Payload/Signature decoding, strict `iss`/`aud`/`sub`/`iat`/`exp`/`jti` verification), `tokenBlacklist.service.js` (post-logout revocation), `auth0.service.js` (OIDC authorization, token exchange, UserInfo, logout)
  - `middleware/` — `session.middleware.js`, `jwt.middleware.js`, `auth0.middleware.js` (`express-oauth2-jwt-bearer` RS256 JWKS verification), `rbac.middleware.js` (server-side permission enforcement)
  - `routes/` — `auth.routes.js` (`/auth/*`) and `api.routes.js` (`/api/*`)
- `public/` — Interactive English security console (`index.html`, `styles.css`, `app.js`)
- `infra/auth0/` — Declarative Auth0 Security as Code (`tenant.yaml`, `deploy.sh`, `provision-users.js`)
- `tests/api/security.collection.json` — Automated Postman/Newman security suite (21 requests, 35 assertions)
- `tests/e2e/oauth-evidence.spec.js` — Playwright E2E evidence capture script
- `tests/evidence/` — Captured English visual evidence screenshots (`01`–`10`)

## Protected Endpoints & RBAC Matrix

| Endpoint | Auth Requirement | Required Permission | Expected Status Codes |
| :--- | :--- | :--- | :--- |
| `GET /api/public/health` | Public | None | `200` |
| `GET /api/profile` | OAuth Session or Bearer Token | Authenticated | `200`, `401` |
| `GET /api/nodes` | Local HS256 JWT or Auth0 RS256 JWT | `read:nodes` | `200`, `401`, `403` |
| `GET /api/admin/audit-logs` | Local HS256 JWT or Auth0 RS256 JWT | `read:audit` | `200`, `401`, `403` |
| `POST /api/admin/nodes/sync` | Local HS256 JWT or Auth0 RS256 JWT | `write:nodes` | `200`, `401`, `403` |
| `GET /api/auth0/nodes` | Auth0 RS256 JWKS (`express-oauth2-jwt-bearer`) | `read:nodes` | `200`, `401`, `403` |
| `GET /api/auth0/admin/audit-logs` | Auth0 RS256 JWKS (`express-oauth2-jwt-bearer`) | `read:audit` | `200`, `401`, `403` |

## Setup & Reproduction Commands

1. **Install dependencies:**
   ```bash
   npm install
   ```
2. **Configure environment variables:**
   Copy `.env.example` to `.env` and fill in Google, GitHub, and Auth0 credentials locally (`.env` is strictly blocked by `.gitignore`).
3. **Deploy Auth0 declaratively as code:**
   ```bash
   bash infra/auth0/deploy.sh
   ```
4. **Start the local server:**
   ```bash
   npm start
   ```
5. **Run automated API security tests (Newman — 21 requests, 35 assertions):**
   ```bash
   npm run test:api
   ```
6. **Run Playwright E2E visual evidence capture:**
   ```bash
   node tests/e2e/oauth-evidence.spec.js --automated
   node tests/e2e/oauth-evidence.spec.js --interactive-oauth
   ```
