/**
 * Server-Side Authentication Router & RBAC Enforcement Middleware
 * Never trusts client-supplied roles or frontend checks; verifies either Auth0 RS256 JWKS
 * tokens or Local HS256 JWTs on the server and enforces exact permissions/scopes.
 */

const { decodeTokenStructure } = require('../services/jwt.service');
const { getAuth0Config } = require('../services/auth0.service');
const { extractBearerToken, verifyLocalJwt } = require('./jwt.middleware');
const { verifyAuth0Jwt } = require('./auth0.middleware');

function authenticateBearerToken(req, res, next) {
  const rawToken = extractBearerToken(req);
  if (!rawToken) {
    return res.status(401).json({
      error: 'unauthorized',
      message: 'Authentication required. Provide a valid Bearer token in the Authorization header.',
      statusCode: 401,
    });
  }

  let decoded;
  try {
    decoded = decodeTokenStructure(rawToken);
  } catch (err) {
    return res.status(401).json({
      error: 'malformed_token',
      message: err.message,
      statusCode: 401,
    });
  }

  const auth0Cfg = getAuth0Config();
  const isAuth0Token =
    decoded.header.alg === 'RS256' ||
    (auth0Cfg.issuerBaseUrl && decoded.payload && decoded.payload.iss === auth0Cfg.issuerBaseUrl);

  if (isAuth0Token) {
    return verifyAuth0Jwt(req, res, next);
  }

  return verifyLocalJwt(req, res, next);
}

function requirePermissions(...requiredPermissions) {
  return (req, res, next) => {
    const authCtx = req.authContext;
    if (!authCtx) {
      return res.status(401).json({
        error: 'unauthorized',
        message: 'Unauthenticated request cannot be authorized.',
        statusCode: 401,
      });
    }

    const granted = Array.isArray(authCtx.permissions) ? authCtx.permissions : [];
    const missing = requiredPermissions.filter((perm) => !granted.includes(perm));

    if (missing.length > 0) {
      return res.status(403).json({
        error: 'forbidden_insufficient_permissions',
        message: `Access denied. Missing required permission(s): ${missing.join(', ')}`,
        requiredPermissions,
        grantedPermissions: granted,
        subject: authCtx.sub,
        statusCode: 403,
      });
    }

    return next();
  };
}

function requireSessionOrBearer(req, res, next) {
  const rawToken = extractBearerToken(req);
  if (rawToken) {
    return authenticateBearerToken(req, res, next);
  }

  if (req.isAuthenticated && req.isAuthenticated() && req.user) {
    req.authContext = {
      tokenType: `session-${req.user.provider || 'oauth'}`,
      sub: req.user.id,
      email: req.user.email || null,
      name: req.user.name,
      role: req.user.role || 'viewer',
      permissions: Array.isArray(req.user.permissions) ? req.user.permissions : ['read:nodes'],
    };
    return next();
  }

  return res.status(401).json({
    error: 'unauthorized',
    message: 'Active authenticated session or valid Bearer token is required.',
    statusCode: 401,
  });
}

module.exports = {
  authenticateBearerToken,
  requirePermissions,
  requireSessionOrBearer,
};
