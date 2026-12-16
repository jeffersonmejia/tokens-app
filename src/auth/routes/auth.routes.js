const express = require('express');

const router = express.Router();

/**
 * Authentication Status Endpoint (Scaffold)
 * Full Google, GitHub, Auth0, JWT, and logout routes implemented in Phase 2.
 */
router.get('/status', (req, res) => {
  res.status(200).json({
    authenticated: Boolean(req.isAuthenticated && req.isAuthenticated()),
    user: req.user || null,
    phase: 'phase-1-scaffolding',
  });
});

module.exports = router;
