/**
 * Auth0 OIDC & OAuth 2.0 Service
 * Handles Auth0 Universal Login authorization URL construction, authorization code
 * exchange, Resource Owner Password-Realm token acquisition (for automated testing),
 * UserInfo profile retrieval, and Auth0 federated logout URL generation.
 */

const crypto = require('crypto');

function getAuth0Config() {
  const domain = process.env.AUTH0_DOMAIN;
  const clientId = process.env.AUTH0_APP_CLIENT_ID;
  const clientSecret = process.env.AUTH0_APP_CLIENT_SECRET;
  const audience = process.env.AUTH0_AUDIENCE || 'https://api.tokens-app.local/v1';
  const callbackUrl = process.env.AUTH0_CALLBACK_URL || 'http://localhost:3000/auth/auth0/callback';
  const issuerBaseUrl = process.env.AUTH0_ISSUER_BASE_URL || (domain ? `https://${domain}/` : '');

  return {
    domain,
    clientId,
    clientSecret,
    audience,
    callbackUrl,
    issuerBaseUrl,
    jwksUri: domain ? `https://${domain}/.well-known/jwks.json` : '',
  };
}

function buildAuthorizationUrl(state) {
  const cfg = getAuth0Config();
  if (!cfg.domain || !cfg.clientId) {
    throw new Error('Auth0 is not configured. Ensure AUTH0_DOMAIN and AUTH0_APP_CLIENT_ID are set.');
  }

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: cfg.clientId,
    redirect_uri: cfg.callbackUrl,
    scope: 'openid profile email read:nodes write:nodes read:audit',
    audience: cfg.audience,
    state: state || crypto.randomBytes(16).toString('hex'),
  });

  return `https://${cfg.domain}/authorize?${params.toString()}`;
}

async function exchangeCodeForTokens(code) {
  const cfg = getAuth0Config();
  const res = await fetch(`https://${cfg.domain}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      grant_type: 'authorization_code',
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
      code,
      redirect_uri: cfg.callbackUrl,
    }),
  });

  const data = await res.json();
  if (!res.ok) {
    throw new Error(`Auth0 token exchange failed (${res.status}): ${data.error_description || data.error}`);
  }
  return data;
}

async function requestPasswordRealmToken({ username, password, scope = 'openid profile email read:nodes write:nodes read:audit' }) {
  const cfg = getAuth0Config();
  const res = await fetch(`https://${cfg.domain}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      grant_type: 'http://auth0.com/oauth/grant-type/password-realm',
      username,
      password,
      audience: cfg.audience,
      scope,
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
      realm: 'Username-Password-Authentication',
    }),
  });

  const data = await res.json();
  if (!res.ok) {
    const err = new Error(data.error_description || data.error || 'Auth0 authentication failed');
    err.status = res.status;
    err.code = data.error || 'auth0_login_failed';
    throw err;
  }
  return data;
}

async function fetchUserInfo(accessToken) {
  const cfg = getAuth0Config();
  const res = await fetch(`https://${cfg.domain}/userinfo`, {
    headers: {
      Authorization: `Bearer ${accessToken}`,
    },
  });

  if (!res.ok) {
    throw new Error(`Auth0 UserInfo request failed (${res.status})`);
  }
  return res.json();
}

function buildLogoutUrl(returnToUrl) {
  const cfg = getAuth0Config();
  const params = new URLSearchParams({
    client_id: cfg.clientId || '',
    returnTo: returnToUrl || process.env.APP_BASE_URL || 'http://localhost:3000',
  });
  return `https://${cfg.domain}/v2/logout?${params.toString()}`;
}

module.exports = {
  getAuth0Config,
  buildAuthorizationUrl,
  exchangeCodeForTokens,
  requestPasswordRealmToken,
  fetchUserInfo,
  buildLogoutUrl,
};
