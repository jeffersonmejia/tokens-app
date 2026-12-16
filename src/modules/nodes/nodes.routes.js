const express = require('express');
const nodesService = require('./nodes.service');

const router = express.Router();

/**
 * Public Health Check Endpoint
 * Preserves baseline distributed service availability without requiring authentication.
 */
router.get('/health', (req, res) => {
  res.status(200).json({
    status: 'ok',
    service: 'tokens-app-distributed-cluster',
    uptimeSeconds: Math.round(process.uptime()),
    timestamp: new Date().toISOString(),
  });
});

/**
 * Public Cluster Summary Endpoint
 * Exposes non-sensitive aggregated cluster metadata.
 */
router.get('/cluster-summary', (req, res) => {
  res.status(200).json(nodesService.getPublicClusterSummary());
});

module.exports = router;
