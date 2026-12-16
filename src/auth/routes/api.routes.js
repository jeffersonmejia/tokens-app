/**
 * Protected Backend API Routes
 * Enforces strict server-side token validation (Local HS256 JWT or Auth0 RS256 JWKS)
 * and RBAC scope/permission checks returning exact HTTP 200, 401, and 403 responses.
 */

const express = require('express');
const nodesService = require('../../modules/nodes/nodes.service');
const auditService = require('../../modules/audit/audit.service');
const {
  authenticateBearerToken,
  requirePermissions,
  requireSessionOrBearer,
} = require('../middleware/rbac.middleware');
const { verifyAuth0Jwt } = require('../middleware/auth0.middleware');

const router = express.Router();

/**
 * Protected Session/Token Profile Resource
 * Accepts active OAuth session (Google/GitHub/Auth0) or valid Bearer token.
 */
router.get('/profile', requireSessionOrBearer, (req, res) => {
  res.status(200).json({
    authenticated: true,
    identity: req.authContext,
    sessionUser: req.user || null,
  });
});

/**
 * Protected Resource 1: Read Distributed Cluster Nodes
 * Requires valid Local JWT or Auth0 RS256 Access Token with `read:nodes` permission.
 */
router.get(
  '/nodes',
  authenticateBearerToken,
  requirePermissions('read:nodes'),
  (req, res) => {
    res.status(200).json({
      resource: 'distributed-cluster-nodes',
      authorizedBy: req.authContext.tokenType,
      subject: req.authContext.sub,
      permissions: req.authContext.permissions,
      nodes: nodesService.listNodes(),
    });
  }
);

/**
 * Protected Resource 2A: Administrative Security Audit Logs
 * Requires valid Local JWT or Auth0 RS256 Access Token with `read:audit` permission.
 * Returns 403 Forbidden for authenticated Viewer tokens that only hold `read:nodes`.
 */
router.get(
  '/admin/audit-logs',
  authenticateBearerToken,
  requirePermissions('read:audit'),
  (req, res) => {
    res.status(200).json({
      resource: 'distributed-admin-audit-logs',
      authorizedBy: req.authContext.tokenType,
      subject: req.authContext.sub,
      permissions: req.authContext.permissions,
      events: auditService.listAuditEvents(),
    });
  }
);

/**
 * Protected Resource 2B: Administrative Cluster Synchronization
 * Requires valid Local JWT or Auth0 RS256 Access Token with `write:nodes` permission.
 */
router.post(
  '/admin/nodes/sync',
  authenticateBearerToken,
  requirePermissions('write:nodes'),
  (req, res) => {
    const result = nodesService.synchronizeCluster(req.authContext.email || req.authContext.sub);
    auditService.recordEvent({
      action: 'CLUSTER_SYNCHRONIZED',
      actor: req.authContext.email || req.authContext.sub,
      provider: req.authContext.tokenType,
      resource: '/api/admin/nodes/sync',
    });

    res.status(200).json({
      resource: 'distributed-cluster-sync',
      authorizedBy: req.authContext.tokenType,
      subject: req.authContext.sub,
      result,
    });
  }
);

/**
 * Dedicated Auth0-Only JWKS Protected Resources
 * Strictly validates RS256 tokens via express-oauth2-jwt-bearer against Auth0 JWKS.
 */
router.get(
  '/auth0/nodes',
  verifyAuth0Jwt,
  requirePermissions('read:nodes'),
  (req, res) => {
    res.status(200).json({
      resource: 'auth0-jwks-protected-nodes',
      validatedVia: 'Auth0 RS256 JWKS (express-oauth2-jwt-bearer)',
      subject: req.authContext.sub,
      issuer: req.authContext.issuer,
      audience: req.authContext.audience,
      permissions: req.authContext.permissions,
      nodes: nodesService.listNodes(),
    });
  }
);

router.get(
  '/auth0/admin/audit-logs',
  verifyAuth0Jwt,
  requirePermissions('read:audit'),
  (req, res) => {
    res.status(200).json({
      resource: 'auth0-jwks-protected-audit-logs',
      validatedVia: 'Auth0 RS256 JWKS (express-oauth2-jwt-bearer)',
      subject: req.authContext.sub,
      issuer: req.authContext.issuer,
      audience: req.authContext.audience,
      permissions: req.authContext.permissions,
      events: auditService.listAuditEvents(),
    });
  }
);

module.exports = router;
