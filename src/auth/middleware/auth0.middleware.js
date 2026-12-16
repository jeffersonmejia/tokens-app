/**
 * Auth0 RS256 JWKS Verification Middleware
 * Uses express-oauth2-jwt-bearer to fetch Auth0 JWKS public keys and strictly
 * validate RS256 cryptographic signature, issuer (iss), audience (aud), and expiration (exp).
 */

const crypto = require('crypto');
const { auth } = require('express-oauth2-jwt-bearer');
const { getAuth0Config } = require('../services/auth0.service');
const { isTokenRevoked } = require('../services/tokenBlacklist.service');
const { extractBearerToken } = require('./jwt.middleware');

let cachedAuth0Verifier = null;
let cachedConfigSignature = '';

function getAuth0JwtCheck() {
  const cfg = getAuth0Config();
  if (!cfg.issuerBaseUrl || !cfg.audience || cfg.issuerBaseUrl.includes('your-tenant')) {
    return null;
  }

  const signature = `${cfg.issuerBaseUrl}|${cfg.audience}`;
  if (!cachedAuth0Verifier || cachedConfigSignature !== signature) {
    cachedAuth0Verifier = auth({
      audience: cfg.audience,
      issuerBaseURL: cfg.issuerBaseUrl,
      tokenSigningAlg: 'RS256',
    });
    cachedConfigSignature = signature;
  }

  return cachedAuth0Verifier;
}

function hashTokenForRevocation(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function verifyAuth0Jwt(req, res, next) {
  const jwtCheck = getAuth0JwtCheck();
  if (!jwtCheck) {
    return res.status(503).json({
      error: 'auth0_not_configured',
      message: 'Auth0 JWKS verifier is not configured on this server.',
      statusCode: 503,
    });
  }

  const rawToken = extractBearerToken(req);
  if (!rawToken) {
    return res.status(401).json({
      error: 'missing_token',
      message: 'Authorization header with Auth0 Bearer token is required.',
      statusCode: 401,
    });
  }

  if (isTokenRevoked(hashTokenForRevocation(rawToken))) {
    return res.status(401).json({
      error: 'token_revoked',
      message: 'Auth0 token has been revoked after logout.',
      statusCode: 401,
    });
  }

  return jwtCheck(req, res, (err) => {
    if (err) {
      return res.status(err.status || err.statusCode || 401).json({
        error: err.code || 'invalid_auth0_token',
        message: err.message || 'Auth0 JWT verification failed against JWKS.',
        statusCode: err.status || err.statusCode || 401,
      });
    }

    const payload = (req.auth && req.auth.payload) || {};
    const scopePermissions =
      typeof payload.scope === 'string' && payload.scope.trim()
        ? payload.scope.trim().split(/\s+/)
        : [];
    const rbacPermissions = Array.isArray(payload.permissions) ? payload.permissions : [];
    const mergedPermissions = [...new Set([...rbacPermissions, ...scopePermissions])];

    req.authContext = {
      tokenType: 'auth0-jwks',
      sub: payload.sub,
      email: payload.email || null,
      name: payload.name || payload.sub,
      role: mergedPermissions.includes('read:audit') || mergedPermissions.includes('write:nodes') ? 'admin' : 'viewer',
      permissions: mergedPermissions,
      issuer: payload.iss,
      audience: payload.aud,
      exp: payload.exp,
      iat: payload.iat,
      rawToken,
    };

    return next();
  });
}

module.exports = {
  verifyAuth0Jwt,
  hashTokenForRevocation,
};
