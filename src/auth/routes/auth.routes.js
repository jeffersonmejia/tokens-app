/**
 * Authentication Routes
 * Implements Google OAuth 2.0 + OIDC, GitHub OAuth 2.0, Auth0 OIDC + Password-Realm,
 * Local JWT issuance/decoding/verification, session status, and full logout with revocation.
 */

const crypto = require('crypto');
const express = require('express');
const passport = require('passport');
const {
  generateLocalToken,
  decodeTokenStructure,
  verifyLocalToken,
  revokeLocalToken,
} = require('../services/jwt.service');
const { revokeToken } = require('../services/tokenBlacklist.service');
const {
  getAuth0Config,
  buildAuthorizationUrl,
  exchangeCodeForTokens,
  requestPasswordRealmToken,
  fetchUserInfo,
  buildLogoutUrl,
} = require('../services/auth0.service');
const { extractBearerToken } = require('../middleware/jwt.middleware');
const { hashTokenForRevocation } = require('../middleware/auth0.middleware');
const auditService = require('../../modules/audit/audit.service');

const router = express.Router();

// -----------------------------------------------------------------------------
// 1. Session & Provider Configuration Status
// -----------------------------------------------------------------------------
router.get('/status', (req, res) => {
  const auth0Cfg = getAuth0Config();
  const isAuthenticated = Boolean(req.isAuthenticated && req.isAuthenticated() && req.user);

  res.status(200).json({
    authenticated: isAuthenticated,
    user: isAuthenticated ? req.user : null,
    providers: {
      google: Boolean(process.env.GOOGLE_CLIENT_ID && !process.env.GOOGLE_CLIENT_ID.includes('your-google')),
      github: Boolean(process.env.GITHUB_CLIENT_ID && !process.env.GITHUB_CLIENT_ID.includes('your-github')),
      auth0: Boolean(auth0Cfg.domain && auth0Cfg.clientId && !auth0Cfg.clientId.includes('populated-after')),
    },
    auth0Metadata: {
      domain: auth0Cfg.domain || null,
      audience: auth0Cfg.audience || null,
      jwksUri: auth0Cfg.jwksUri || null,
    },
  });
});

// -----------------------------------------------------------------------------
// 2. Google OAuth 2.0 + OpenID Connect
// -----------------------------------------------------------------------------
router.get(
  '/google',
  passport.authenticate('google', {
    scope: ['openid', 'profile', 'email'],
    prompt: 'select_account',
  })
);

router.get(
  '/google/callback',
  passport.authenticate('google', { failureRedirect: '/?authError=google_auth_failed' }),
  (req, res) => {
    auditService.recordEvent({
      action: 'OAUTH_LOGIN_SUCCESS',
      actor: req.user.email || req.user.id,
      provider: 'google',
      resource: '/auth/google/callback',
    });
    res.redirect('/?login=google');
  }
);

// -----------------------------------------------------------------------------
// 3. GitHub OAuth 2.0
// -----------------------------------------------------------------------------
router.get(
  '/github',
  passport.authenticate('github', {
    scope: ['read:user', 'user:email'],
  })
);

router.get(
  '/github/callback',
  passport.authenticate('github', { failureRedirect: '/?authError=github_auth_failed' }),
  (req, res) => {
    auditService.recordEvent({
      action: 'OAUTH_LOGIN_SUCCESS',
      actor: req.user.username || req.user.id,
      provider: 'github',
      resource: '/auth/github/callback',
    });
    res.redirect('/?login=github');
  }
);

// -----------------------------------------------------------------------------
// 4. Auth0 OIDC Interactive Login & Automated Token Acquisition
// -----------------------------------------------------------------------------
router.get('/auth0', (req, res, next) => {
  try {
    const state = crypto.randomBytes(16).toString('hex');
    req.session.auth0OAuthState = state;
    const url = buildAuthorizationUrl(state);
    res.redirect(url);
  } catch (err) {
    next(err);
  }
});

router.get('/auth0/callback', async (req, res) => {
  const { code, state, error, error_description: errorDescription } = req.query;

  if (error) {
    return res.redirect(`/?authError=${encodeURIComponent(errorDescription || error)}`);
  }

  if (!code || !state || state !== req.session.auth0OAuthState) {
    return res.redirect('/?authError=invalid_auth0_state');
  }

  delete req.session.auth0OAuthState;

  try {
    const tokenSet = await exchangeCodeForTokens(code);
    const userInfo = await fetchUserInfo(tokenSet.access_token);
    const decodedAccess = decodeTokenStructure(tokenSet.access_token);
    const permissions = Array.isArray(decodedAccess.payload.permissions)
      ? decodedAccess.payload.permissions
      : [];

    const normalizedUser = {
      id: userInfo.sub,
      provider: 'auth0',
      protocol: 'OpenID Connect + Auth0 RBAC (RS256 JWKS)',
      name: userInfo.name || userInfo.nickname || userInfo.email,
      email: userInfo.email || null,
      emailVerified: Boolean(userInfo.email_verified),
      picture: userInfo.picture || null,
      role: permissions.includes('read:audit') || permissions.includes('write:nodes') ? 'admin' : 'viewer',
      permissions,
      hasIdToken: Boolean(tokenSet.id_token),
      authenticatedAt: new Date().toISOString(),
    };

    req.session.auth0AccessToken = tokenSet.access_token;

    req.login(normalizedUser, (loginErr) => {
      if (loginErr) {
        return res.redirect('/?authError=auth0_session_error');
      }
      auditService.recordEvent({
        action: 'AUTH0_LOGIN_SUCCESS',
        actor: normalizedUser.email || normalizedUser.id,
        provider: 'auth0',
        resource: '/auth/auth0/callback',
      });
      return res.redirect('/?login=auth0');
    });
  } catch (err) {
    return res.redirect(`/?authError=${encodeURIComponent(err.message)}`);
  }
});

/**
 * Auth0 Password-Realm Token Endpoint (used by automated Newman/Playwright security tests
 * and the dashboard Auth0 lab using the declaratively provisioned test accounts).
 */
router.post('/auth0/token', async (req, res) => {
  try {
    const { role, username, password } = req.body || {};

    let resolvedEmail = username;
    let resolvedPassword = password;

    if (!resolvedEmail && role === 'admin') {
      resolvedEmail = process.env.AUTH0_TEST_ADMIN_EMAIL || 'admin.test@tokens-app.local';
      resolvedPassword = process.env.AUTH0_TEST_ADMIN_PASSWORD;
    } else if (!resolvedEmail && role === 'viewer') {
      resolvedEmail = process.env.AUTH0_TEST_VIEWER_EMAIL || 'viewer.test@tokens-app.local';
      resolvedPassword = process.env.AUTH0_TEST_VIEWER_PASSWORD;
    }

    if (!resolvedEmail || !resolvedPassword) {
      return res.status(400).json({
        error: 'missing_credentials',
        message: 'Provide username/password or a valid test role ("admin" or "viewer").',
        statusCode: 400,
      });
    }

    const tokenSet = await requestPasswordRealmToken({
      username: resolvedEmail,
      password: resolvedPassword,
    });

    const decodedAccess = decodeTokenStructure(tokenSet.access_token);
    const decodedId = tokenSet.id_token ? decodeTokenStructure(tokenSet.id_token) : null;

    auditService.recordEvent({
      action: 'AUTH0_TOKEN_ISSUED',
      actor: resolvedEmail,
      provider: 'auth0',
      resource: '/auth/auth0/token',
    });

    return res.status(200).json({
      tokenType: tokenSet.token_type,
      expiresIn: tokenSet.expires_in,
      scope: tokenSet.scope,
      accessToken: tokenSet.access_token,
      idToken: tokenSet.id_token || null,
      decodedAccessToken: decodedAccess,
      decodedIdToken: decodedId,
    });
  } catch (err) {
    return res.status(err.status || 401).json({
      error: err.code || 'auth0_token_error',
      message: err.message,
      statusCode: err.status || 401,
    });
  }
});

// -----------------------------------------------------------------------------
// 5. Local JWT Issuance, Decoding & Strict Verification Endpoints
// -----------------------------------------------------------------------------
router.post('/jwt/issue', (req, res) => {
  try {
    const { role = 'viewer', email, name, expiresIn } = req.body || {};
    const normalizedRole = role === 'admin' ? 'admin' : 'viewer';

    const issued = generateLocalToken({
      sub: `local|${normalizedRole}-${Date.now()}`,
      email: email || `${normalizedRole}@tokens-app.local`,
      name: name || (normalizedRole === 'admin' ? 'Local Cluster Admin' : 'Local Cluster Viewer'),
      role: normalizedRole,
      expiresIn,
    });

    auditService.recordEvent({
      action: 'LOCAL_JWT_ISSUED',
      actor: issued.decoded.payload.email,
      provider: 'local-jwt',
      resource: '/auth/jwt/issue',
      metadata: { role: normalizedRole, jti: issued.jti },
    });

    return res.status(200).json({
      tokenType: 'Bearer',
      accessToken: issued.token,
      jti: issued.jti,
      decoded: issued.decoded,
    });
  } catch (err) {
    return res.status(400).json({
      error: 'jwt_issue_failed',
      message: err.message,
      statusCode: 400,
    });
  }
});

router.post('/jwt/decode', (req, res) => {
  try {
    const token = (req.body && req.body.token) || extractBearerToken(req);
    const decoded = decodeTokenStructure(token);
    return res.status(200).json({
      validStructure: true,
      warning: 'Decoding inspects Base64URL segments only; cryptographic signature is NOT verified by decode.',
      decoded,
    });
  } catch (err) {
    return res.status(400).json({
      error: 'jwt_decode_failed',
      message: err.message,
      statusCode: 400,
    });
  }
});

router.post('/jwt/verify', (req, res) => {
  try {
    const token = (req.body && req.body.token) || extractBearerToken(req);
    const verifiedPayload = verifyLocalToken(token);
    const decoded = decodeTokenStructure(token);

    return res.status(200).json({
      valid: true,
      checkedClaims: ['signature(HS256)', 'exp', 'iss', 'aud', 'sub', 'iat', 'jti(not_revoked)'],
      header: decoded.header,
      payload: verifiedPayload,
    });
  } catch (err) {
    return res.status(err.status || 401).json({
      valid: false,
      error: err.code || 'jwt_verification_failed',
      message: err.message,
      statusCode: err.status || 401,
    });
  }
});

// -----------------------------------------------------------------------------
// 6. Logout (Session Destruction + Token Revocation)
// -----------------------------------------------------------------------------
function handleLogout(req, res) {
  const actor = (req.user && (req.user.email || req.user.id)) || 'bearer-client';
  const provider = (req.user && req.user.provider) || 'token';
  const bearerToken = extractBearerToken(req) || (req.body && req.body.token) || null;
  let tokenRevoked = false;

  if (bearerToken) {
    try {
      const decoded = decodeTokenStructure(bearerToken);
      if (decoded.payload && decoded.payload.jti) {
        tokenRevoked = revokeLocalToken(bearerToken);
      } else {
        tokenRevoked = revokeToken(hashTokenForRevocation(bearerToken), decoded.payload && decoded.payload.exp);
      }
    } catch {
      // Ignore malformed token on logout, still clear session
    }
  }

  if (req.session && req.session.auth0AccessToken) {
    try {
      const decodedAuth0 = decodeTokenStructure(req.session.auth0AccessToken);
      revokeToken(
        hashTokenForRevocation(req.session.auth0AccessToken),
        decodedAuth0.payload && decodedAuth0.payload.exp
      );
      tokenRevoked = true;
    } catch {
      // ignore
    }
  }

  const finishResponse = () => {
    res.clearCookie('tokens_app.sid');
    auditService.recordEvent({
      action: 'LOGOUT_COMPLETED',
      actor,
      provider,
      resource: '/auth/logout',
      metadata: { tokenRevoked },
    });

    if (req.method === 'GET' && req.query.federated === 'true' && provider === 'auth0') {
      return res.redirect(buildLogoutUrl());
    }

    if (req.method === 'GET' && req.accepts('html') && !req.headers.authorization) {
      return res.redirect('/?loggedOut=true');
    }

    return res.status(200).json({
      loggedOut: true,
      sessionDestroyed: true,
      tokenRevoked,
      message: 'Session destroyed and token revoked successfully.',
    });
  };

  if (req.logout) {
    req.logout(() => {
      if (req.session) {
        req.session.destroy(() => finishResponse());
      } else {
        finishResponse();
      }
    });
  } else if (req.session) {
    req.session.destroy(() => finishResponse());
  } else {
    finishResponse();
  }
}

router.post('/logout', handleLogout);
router.get('/logout', handleLogout);

module.exports = router;
