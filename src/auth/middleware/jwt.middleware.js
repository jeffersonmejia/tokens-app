/**
 * Local JWT Verification Middleware
 * Extracts Bearer token from Authorization header and validates signature, exp, iss,
 * aud, sub, iat, and revocation status strictly on the server.
 */

const { verifyLocalToken } = require('../services/jwt.service');

function extractBearerToken(req) {
  const authHeader = req.headers.authorization;
  if (!authHeader || typeof authHeader !== 'string') {
    return null;
  }
  const [scheme, token] = authHeader.trim().split(/\s+/);
  if (!scheme || scheme.toLowerCase() !== 'bearer' || !token) {
    return null;
  }
  return token;
}

function verifyLocalJwt(req, res, next) {
  const token = extractBearerToken(req);
  if (!token) {
    return res.status(401).json({
      error: 'missing_token',
      message: 'Authorization header with Bearer token is required.',
      statusCode: 401,
    });
  }

  try {
    const payload = verifyLocalToken(token);
    const scopePermissions =
      typeof payload.scope === 'string' && payload.scope.trim()
        ? payload.scope.trim().split(/\s+/)
        : [];
    const permissions = Array.isArray(payload.permissions)
      ? payload.permissions
      : scopePermissions;

    req.authContext = {
      tokenType: 'local-jwt',
      sub: payload.sub,
      email: payload.email || null,
      name: payload.name || payload.sub,
      role: payload.role || 'viewer',
      permissions,
      issuer: payload.iss,
      audience: payload.aud,
      jti: payload.jti || null,
      exp: payload.exp,
      iat: payload.iat,
      rawToken: token,
    };
    return next();
  } catch (err) {
    return res.status(err.status || 401).json({
      error: err.code || 'invalid_token',
      message: err.message || 'Invalid or expired JWT.',
      statusCode: 401,
    });
  }
}

module.exports = {
  extractBearerToken,
  verifyLocalJwt,
};
