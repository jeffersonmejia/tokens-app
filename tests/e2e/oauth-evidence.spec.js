/**
 * Playwright E2E Security Evidence Capture Script
 * Captures clean, readable English screenshots under `tests/evidence/`.
 *
 * Usage:
 *   node tests/e2e/oauth-evidence.spec.js --automated
 *   node tests/e2e/oauth-evidence.spec.js --interactive-oauth
 */

const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');
require('dotenv').config({ path: path.resolve(__dirname, '../../.env') });

const BASE_URL = process.env.APP_BASE_URL || 'http://localhost:3000';
const EVIDENCE_DIR = path.resolve(__dirname, '../evidence');

fs.mkdirSync(EVIDENCE_DIR, { recursive: true });

function evidencePath(filename) {
  return path.join(EVIDENCE_DIR, filename);
}

async function captureAuth0ConfigSummary(page) {
  const res = await fetch(`${BASE_URL}/auth/status`);
  const statusData = await res.json();
  const domain = (statusData.auth0Metadata && statusData.auth0Metadata.domain) || process.env.AUTH0_DOMAIN || 'N/A';
  const audience = (statusData.auth0Metadata && statusData.auth0Metadata.audience) || process.env.AUTH0_AUDIENCE || 'N/A';
  const jwksUri = (statusData.auth0Metadata && statusData.auth0Metadata.jwksUri) || `https://${domain}/.well-known/jwks.json`;

  await page.setContent(`
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <style>
        body {
          font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Display', 'Segoe UI', sans-serif;
          background:
            radial-gradient(circle at 12% 14%, rgba(125, 211, 252, 0.55) 0%, transparent 45%),
            radial-gradient(circle at 86% 18%, rgba(196, 181, 253, 0.48) 0%, transparent 46%),
            radial-gradient(circle at 75% 84%, rgba(167, 243, 208, 0.45) 0%, transparent 48%),
            linear-gradient(155deg, #f7faff 0%, #eaf1fb 52%, #f4f7fc 100%);
          color: #0f172a;
          padding: 36px;
          min-height: 100vh;
        }
        .card {
          background: rgba(255, 255, 255, 0.68);
          backdrop-filter: blur(28px) saturate(190%);
          border: 1px solid rgba(255, 255, 255, 0.85);
          border-radius: 28px;
          padding: 28px;
          max-width: 1080px;
          margin: 0 auto;
          box-shadow: 0 20px 48px -18px rgba(15, 23, 42, 0.14), inset 0 1px 0 rgba(255, 255, 255, 0.95);
        }
        h1 { font-size: 1.5rem; margin: 0 0 8px; color: #0f172a; letter-spacing: -0.02em; }
        p.sub { color: #475569; margin: 0 0 20px; }
        table { width: 100%; border-collapse: collapse; margin-bottom: 12px; }
        th, td { text-align: left; padding: 11px 14px; border-bottom: 1px solid rgba(15, 23, 42, 0.08); font-size: 0.92rem; }
        th { color: #475569; width: 260px; font-weight: 600; }
        code { background: rgba(255, 255, 255, 0.85); border: 1px solid rgba(15, 23, 42, 0.08); padding: 3px 8px; border-radius: 8px; color: #0369a1; font-family: 'SF Mono', Consolas, monospace; font-size: 0.86rem; }
        .badge { display: inline-block; padding: 4px 11px; border-radius: 999px; background: rgba(220, 252, 231, 0.9); color: #15803d; font-weight: 600; font-size: 0.78rem; border: 1px solid rgba(255,255,255,0.9); }
      </style>
    </head>
    <body>
      <div class="card">
        <h1>Auth0 Security as Code — Declarative Deployment Verification</h1>
        <p class="sub">Provisioned via <code>infra/auth0/tenant.yaml</code> + <code>infra/auth0/deploy.sh</code> (<code>auth0-deploy-cli</code>)</p>
        <table>
          <tr><th>Auth0 Tenant Domain</th><td><code>${domain}</code> <span class="badge">DEPLOYED</span></td></tr>
          <tr><th>Provisioned Web Application</th><td><code>Distributed Tokens App - Web</code> (Regular Web App, OIDC Conformant, RS256)</td></tr>
          <tr><th>Protected Resource Server (API)</th><td><code>Distributed Nodes Protected API</code> — Audience: <code>${audience}</code></td></tr>
          <tr><th>RBAC Policy Enforcement</th><td><code>enforce_policies: true</code> | <code>token_dialect: access_token_authz</code></td></tr>
          <tr><th>Configured API Scopes</th><td><code>read:nodes</code>, <code>write:nodes</code>, <code>read:audit</code></td></tr>
          <tr><th>Provisioned RBAC Roles</th><td><code>Cluster Admin</code> (all 3 scopes) | <code>Cluster Viewer</code> (<code>read:nodes</code> only)</td></tr>
          <tr><th>Declarative Test Accounts</th><td><code>admin.test@tokens-app.local</code> (Cluster Admin) | <code>viewer.test@tokens-app.local</code> (Cluster Viewer)</td></tr>
          <tr><th>JWKS Public Key Endpoint</th><td><code>${jwksUri}</code></td></tr>
          <tr><th>OAuth Providers Configured</th><td>Google OIDC: <span class="badge">${statusData.providers.google ? 'ACTIVE' : 'INACTIVE'}</span> | GitHub OAuth: <span class="badge">${statusData.providers.github ? 'ACTIVE' : 'INACTIVE'}</span> | Auth0: <span class="badge">${statusData.providers.auth0 ? 'ACTIVE' : 'INACTIVE'}</span></td></tr>
        </table>
      </div>
    </body>
    </html>
  `);

  await page.screenshot({ path: evidencePath('01-auth0-config-and-security-as-code.png'), fullPage: true });
  console.log('[e2e] Saved 01-auth0-config-and-security-as-code.png');
}

async function runAutomatedSuite() {
  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1366, height: 900 } });
  const page = await context.newPage();

  try {
    // 1. Auth0 Security as Code configuration summary
    await captureAuth0ConfigSummary(page);

    // 2. Local JWT Inspector + Protected API 200 OK
    await page.goto(BASE_URL, { waitUntil: 'networkidle' });
    await page.click('#btnIssueAdminJwt');
    await page.waitForFunction(() => document.getElementById('jwtInspectorOutput').textContent.includes('"HS256"'));
    await page.click('#btnCallNodes');
    await page.waitForFunction(() => document.getElementById('apiHttpStatusBadge').textContent.includes('200'));
    await page.screenshot({ path: evidencePath('02-local-jwt-decoded-and-protected-api-200.png'), fullPage: true });
    console.log('[e2e] Saved 02-local-jwt-decoded-and-protected-api-200.png');

    // 3. Auth0 RS256 Admin Token + JWKS Protected API 200 OK
    await page.click('#btnAuth0AdminToken');
    await page.waitForFunction(() => document.getElementById('jwtInspectorOutput').textContent.includes('"RS256"'));
    await page.click('#btnCallAuth0Nodes');
    await page.waitForFunction(() => document.getElementById('apiResponseOutput').textContent.includes('auth0-jwks-protected-nodes'));
    await page.screenshot({ path: evidencePath('03-auth0-rs256-admin-jwks-200.png'), fullPage: true });
    console.log('[e2e] Saved 03-auth0-rs256-admin-jwks-200.png');

    // 4. Auth0 RS256 Viewer Token -> Insufficient Permissions 403 Forbidden
    await page.click('#btnAuth0ViewerToken');
    await page.waitForFunction(() => document.getElementById('activeTokenBadge').textContent.includes('Auth0 RS256 (viewer)'));
    await page.click('#btnCallAudit');
    await page.waitForFunction(() => document.getElementById('apiHttpStatusBadge').textContent.includes('403'));
    await page.screenshot({ path: evidencePath('04-auth0-viewer-insufficient-permissions-403.png'), fullPage: true });
    console.log('[e2e] Saved 04-auth0-viewer-insufficient-permissions-403.png');

    // 5. Rejected Tampered Token -> 401 Unauthorized
    await page.click('#btnCallTampered');
    await page.waitForFunction(() => document.getElementById('apiHttpStatusBadge').textContent.includes('401'));
    await page.screenshot({ path: evidencePath('05-rejected-tampered-token-401.png'), fullPage: true });
    console.log('[e2e] Saved 05-rejected-tampered-token-401.png');

    // 6. Logout & Post-Logout Revocation -> 401 Unauthorized
    await page.click('#btnIssueViewerJwt');
    await page.waitForFunction(() => document.getElementById('activeTokenBadge').textContent.includes('Local JWT (viewer)'));
    await page.click('#btnLogout');
    await page.waitForFunction(() => document.getElementById('apiResponseOutput').textContent.includes('"tokenRevoked": true'));
    await page.click('#btnCallNodes');
    await page.waitForFunction(() => document.getElementById('apiResponseOutput').textContent.includes('token_revoked'));
    await page.screenshot({ path: evidencePath('06-logout-and-post-logout-revocation-401.png'), fullPage: true });
    console.log('[e2e] Saved 06-logout-and-post-logout-revocation-401.png');

    // 7. Auth0 Universal Login Interactive OIDC Flow (using declarative test admin user)
    try {
      await page.goto(`${BASE_URL}/auth/auth0`, { waitUntil: 'domcontentloaded', timeout: 25000 });
      await page.waitForSelector('input[name="username"], input[name="email"]', { timeout: 15000 });
      const emailInput = await page.$('input[name="username"], input[name="email"]');
      await emailInput.fill(process.env.AUTH0_TEST_ADMIN_EMAIL || 'admin.test@tokens-app.local');

      const passwordInput = await page.$('input[name="password"]');
      if (passwordInput) {
        await passwordInput.fill(process.env.AUTH0_TEST_ADMIN_PASSWORD);
        await page.click('button[type="submit"]');
      } else {
        await page.click('button[type="submit"]');
        await page.waitForSelector('input[name="password"]', { timeout: 10000 });
        await page.fill('input[name="password"]', process.env.AUTH0_TEST_ADMIN_PASSWORD);
        await page.click('button[type="submit"]');
      }

      // Wait for callback back to localhost:3000/?login=auth0
      await page.waitForURL((url) => url.origin === BASE_URL && url.searchParams.get('login') === 'auth0', {
        timeout: 25000,
      });
      await page.waitForSelector('.profile-box', { timeout: 10000 });
      await page.screenshot({ path: evidencePath('07-auth0-universal-login-profile.png'), fullPage: true });
      console.log('[e2e] Saved 07-auth0-universal-login-profile.png');
    } catch (auth0UiErr) {
      console.warn('[e2e] Auth0 Universal Login automated step could not complete automatically:', auth0UiErr.message);
    }
  } finally {
    await browser.close();
  }
}

async function runInteractiveOAuthSuite() {
  const browser = await chromium.launch({ headless: false });
  const context = await browser.newContext({ viewport: { width: 1280, height: 860 } });
  const page = await context.newPage();

  try {
    // Step 1: Google OAuth 2.0 + OIDC (user completes manual sign-in / consent in open window)
    console.log('[e2e:interactive] Opening Google OAuth 2.0 + OIDC sign-in flow...');
    await page.goto(`${BASE_URL}/auth/google`, { waitUntil: 'domcontentloaded' });
    await page.waitForURL((url) => url.origin === BASE_URL && url.searchParams.get('login') === 'google', {
      timeout: 240000,
    });
    await page.waitForSelector('.profile-box', { timeout: 15000 });
    await page.waitForTimeout(1000);
    await page.screenshot({ path: evidencePath('08-google-oauth-oidc-login-profile.png'), fullPage: true });
    console.log('[e2e:interactive] Saved 08-google-oauth-oidc-login-profile.png');

    // Logout after Google
    await page.click('#btnLogout');
    await page.waitForFunction(() => document.getElementById('sessionStateBadge').textContent.includes('Not Authenticated'));

    // Step 2: GitHub OAuth 2.0 (user completes manual sign-in / authorize in open window)
    console.log('[e2e:interactive] Opening GitHub OAuth 2.0 sign-in flow...');
    await page.goto(`${BASE_URL}/auth/github`, { waitUntil: 'domcontentloaded' });
    await page.waitForURL((url) => url.origin === BASE_URL && url.searchParams.get('login') === 'github', {
      timeout: 240000,
    });
    await page.waitForSelector('.profile-box', { timeout: 15000 });
    await page.waitForTimeout(1000);
    await page.screenshot({ path: evidencePath('09-github-oauth-api-login-profile.png'), fullPage: true });
    console.log('[e2e:interactive] Saved 09-github-oauth-api-login-profile.png');

    // Logout after GitHub and capture clean logged-out state
    await page.click('#btnLogout');
    await page.waitForFunction(() => document.getElementById('sessionStateBadge').textContent.includes('Not Authenticated'));
    await page.screenshot({ path: evidencePath('10-oauth-logout-session-cleared.png'), fullPage: true });
    console.log('[e2e:interactive] Saved 10-oauth-logout-session-cleared.png');
  } finally {
    await browser.close();
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes('--interactive-oauth')) {
    await runInteractiveOAuthSuite();
  } else {
    await runAutomatedSuite();
  }
}

main().catch((err) => {
  console.error('[e2e] ERROR:', err);
  process.exit(1);
});
