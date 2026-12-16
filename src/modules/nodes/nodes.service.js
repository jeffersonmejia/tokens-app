/**
 * Distributed Cluster Nodes Service
 * Business module managing node inventory, health telemetry, and synchronization state.
 * Kept strictly decoupled from authentication logic under src/auth/.
 */

const initialNodes = [
  {
    id: 'node-us-east-01',
    name: 'Primary Coordinator US-East',
    region: 'us-east-1',
    role: 'coordinator',
    status: 'healthy',
    latencyMs: 14,
    cpuUsagePct: 38.4,
    memoryUsagePct: 61.2,
    lastSyncAt: '2026-12-16T12:00:00.000Z',
  },
  {
    id: 'node-sa-east-02',
    name: 'Replica Worker SA-East',
    region: 'sa-east-1',
    role: 'worker',
    status: 'healthy',
    latencyMs: 42,
    cpuUsagePct: 29.1,
    memoryUsagePct: 48.7,
    lastSyncAt: '2026-12-16T12:00:00.000Z',
  },
  {
    id: 'node-eu-west-03',
    name: 'Replica Worker EU-West',
    region: 'eu-west-1',
    role: 'worker',
    status: 'degraded',
    latencyMs: 89,
    cpuUsagePct: 74.6,
    memoryUsagePct: 82.0,
    lastSyncAt: '2026-12-16T11:54:00.000Z',
  },
];

let clusterNodes = initialNodes.map((node) => ({ ...node }));

function listNodes() {
  return clusterNodes.map((node) => ({ ...node }));
}

function getNodeById(nodeId) {
  const found = clusterNodes.find((node) => node.id === nodeId);
  return found ? { ...found } : null;
}

function getPublicClusterSummary() {
  const totalNodes = clusterNodes.length;
  const healthyNodes = clusterNodes.filter((n) => n.status === 'healthy').length;
  const degradedNodes = totalNodes - healthyNodes;

  return {
    clusterName: 'distributed-tokens-cluster',
    totalNodes,
    healthyNodes,
    degradedNodes,
    regions: [...new Set(clusterNodes.map((n) => n.region))],
    timestamp: new Date().toISOString(),
  };
}

function synchronizeCluster(actor) {
  const syncTimestamp = new Date().toISOString();
  clusterNodes = clusterNodes.map((node) => ({
    ...node,
    status: 'healthy',
    latencyMs: Math.max(10, Math.round(node.latencyMs * 0.85)),
    lastSyncAt: syncTimestamp,
  }));

  return {
    synchronizedAt: syncTimestamp,
    triggeredBy: actor,
    updatedNodes: clusterNodes.length,
    nodes: listNodes(),
  };
}

function resetNodesForTests() {
  clusterNodes = initialNodes.map((node) => ({ ...node }));
}

module.exports = {
  listNodes,
  getNodeById,
  getPublicClusterSummary,
  synchronizeCluster,
  resetNodesForTests,
};
