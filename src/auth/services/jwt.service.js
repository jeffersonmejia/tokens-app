/**
 * Local JWT Service
 * Generates HS256 JWTs, decodes Header/Payload/Signature structures, and strictly
 * validates cryptographic signature, expiration (exp), issuer (iss), audience (aud),
 * subject (sub), issued-at (iat), and post-logout revocation status (jti).
 */

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { isTokenRevoked, revokeToken } = require('./tokenBlacklist.service');

const ROLE_PERMISSIONS = {
  viewer: ['read:nodes'],
  admin: ['read:nodes', 'write:nodes', 'read:audit'],
};

function getJwtConfig() {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.length < 16) {
    throw new Error('JWT_SECRET must be configured with at least 16 characters');
  }
  return {
    secret,
    issuer: process.env.JWT_ISSUER || 'https://tokens-app.local',
    audience: process.env.JWT_AUDIENCE || 'https://api.tokens-app.local/v1',
    expiresIn: process.env.JWT_EXPIRES_IN || '15m',
  };
}

function generateLocalToken({
  sub,
  email,
  name,
  role = 'viewer',
  permissions,
  provider = 'local-jwt',
  expiresIn,
  iatOverride,
} = {}) {
  const config = getJwtConfig();
  const normalizedRole = role === 'admin' ? 'admin' : 'viewer';
  const assignedPermissions = Array.isArray(permissions)
    ? permissions
    : ROLE_PERMISSIONS[normalizedRole];
  const jti = crypto.randomUUID();

  const payload = {
    email: email || `${normalizedRole}@tokens-app.local`,
    name: name || (normalizedRole === 'admin' ? 'Local Admin User' : 'Local Viewer User'),
    role: normalizedRole,
    permissions: assignedPermissions,
    scope: assignedPermissions.join(' '),
    provider,
  };

  if (typeof iatOverride === 'number') {
    payload.iat = iatOverride;
  }

  const token = jwt.sign(payload, config.secret, {
    algorithm: 'HS256',
    issuer: config.issuer,
    audience: config.audience,
    subject: sub || `local|${normalizedRole}-001`,
    jwtid: jti,
    expiresIn: expiresIn !== undefined ? expiresIn : config.expiresIn,
  });

  return {
    token,
    jti,
    decoded: decodeTokenStructure(token),
  };
}

function decodeTokenStructure(token) {
  if (!token || typeof token !== 'string') {
    throw new Error('Token must be a non-empty string');
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed JWT: expected 3 dot-separated Base64URL segments (Header.Payload.Signature)');
  }

  const [rawHeader, rawPayload, rawSignature] = parts;
  let header;
  let payload;

  try {
    header = JSON.parse(Buffer.from(rawHeader, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(rawPayload, 'base64url').toString('utf8'));
  } catch {
    throw new Error('Malformed JWT: header or payload is not valid Base64URL-encoded JSON');
  }

  return {
    header,
    payload,
    signature: rawSignature,
    segments: {
      headerBase64Url: rawHeader,
      payloadBase64Url: rawPayload,
      signatureBase64Url: rawSignature,
    },
  };
}

function verifyLocalToken(token) {
  const config = getJwtConfig();

  if (!token || typeof token !== 'string') {
    const err = new Error('Missing authentication token');
    err.code = 'token_missing';
    err.status = 401;
    throw err;
  }

  let verifiedPayload;
  try {
    verifiedPayload = jwt.verify(token, config.secret, {
      algorithms: ['HS256'],
      issuer: config.issuer,
      audience: config.audience,
      complete: false,
    });
  } catch (jwtErr) {
    const err = new Error(jwtErr.message || 'Token verification failed');
    err.status = 401;
    if (jwtErr.name === 'TokenExpiredError') {
      err.code = 'token_expired';
    } else if (jwtErr.name === 'JsonWebTokenError') {
      err.code = 'token_invalid';
    } else {
      err.code = 'token_verification_failed';
    }
    throw err;
  }

  // Strict claim validation: sub and iat must be present and valid
  if (!verifiedPayload.sub || typeof verifiedPayload.sub !== 'string') {
    const err = new Error('Token missing required subject (sub) claim');
    err.code = 'invalid_subject';
    err.status = 401;
    throw err;
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (typeof verifiedPayload.iat !== 'number' || verifiedPayload.iat > nowSeconds + 60) {
    const err = new Error('Token has invalid or future issued-at (iat) claim');
    err.code = 'invalid_iat';
    err.status = 401;
    throw err;
  }

  if (verifiedPayload.jti && isTokenRevoked(verifiedPayload.jti)) {
    const err = new Error('Token has been revoked (post-logout invalidation)');
    err.code = 'token_revoked';
    err.status = 401;
    throw err;
  }

  return verifiedPayload;
}

function revokeLocalToken(token) {
  const decoded = decodeTokenStructure(token);
  if (decoded.payload && decoded.payload.jti) {
    return revokeToken(decoded.payload.jti, decoded.payload.exp);
  }
  return false;
}

module.exports = {
  ROLE_PERMISSIONS,
  generateLocalToken,
  decodeTokenStructure,
  verifyLocalToken,
  revokeLocalToken,
};
