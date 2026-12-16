/**
 * Distributed Audit Log Service
 * Captures administrative and security-relevant cluster operations in memory.
 */

const auditEvents = [
  {
    id: 'evt-001',
    action: 'CLUSTER_BOOTSTRAPPED',
    actor: 'system',
    provider: 'internal',
    resource: '/api/nodes',
    timestamp: '2026-12-16T12:00:00.000Z',
  },
];

function recordEvent({ action, actor, provider = 'unknown', resource = 'unknown', metadata = {} }) {
  const event = {
    id: `evt-${String(auditEvents.length + 1).padStart(3, '0')}`,
    action,
    actor,
    provider,
    resource,
    metadata,
    timestamp: new Date().toISOString(),
  };
  auditEvents.unshift(event);
  if (auditEvents.length > 100) {
    auditEvents.pop();
  }
  return event;
}

function listAuditEvents() {
  return auditEvents.map((evt) => ({ ...evt }));
}

module.exports = {
  recordEvent,
  listAuditEvents,
};
