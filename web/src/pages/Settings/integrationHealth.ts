import type { Integration, IntegrationOperation } from '../../lib/types'
import type { Health } from './channelHealth'
import { matchesCurrentOperationRevision, TERMINAL_STATES } from './integrationProviders'

export function currentSuccessfulTest(integration: Integration, operations: IntegrationOperation[]) {
  return operations.find((operation) =>
    operation.type === 'test' && operation.state === 'succeeded' && matchesCurrentOperationRevision(operation, integration),
  )
}

export function testHistoryIncomplete(operations: IntegrationOperation[]) {
  // listIntegrationOperations returns up to 50 entries without a total or next-page marker.
  return operations.length >= 50 || operations.some((operation) =>
    operation.type === 'test' && operation.state === 'succeeded' &&
    (operation.connectionRevision === undefined || operation.credentialRevision === undefined),
  )
}

/** Operations are ordered newest first. A partial poll cannot refresh stale data. */
export function ciHealth(integration: Integration, operations: IntegrationOperation[], now = Date.now(), supportsPoll = true, documentation = false): Health {
  const latest = operations[0]
  const active = operations.find((operation) => !TERMINAL_STATES.has(operation.state))
  if (active) return { label: 'Running', tone: 'neutral' }
  if (latest?.state === 'failed') return { label: 'Error', tone: 'danger' }
  if (integration.enabled && supportsPoll) {
    const poll = operations.find((operation) => operation.type === 'poll' && operation.state === 'succeeded')
    const staleAfter = Math.max(integration.pollIntervalSeconds * 2, 600) * 1000
    if (!poll || now - Date.parse(poll.finishedAt ?? poll.updatedAt) > staleAfter) return { label: 'Stale', tone: 'warning' }
  }
  if (latest?.state === 'partial') return { label: 'Partial', tone: 'warning' }
  if (!integration.enabled) return { label: 'Disabled', tone: 'neutral' }
  if (documentation && !currentSuccessfulTest(integration, operations)) {
    return { label: testHistoryIncomplete(operations) ? 'Test unconfirmed' : 'Untested', tone: 'neutral' }
  }
  if (!documentation && !supportsPoll && latest?.state !== 'succeeded') return { label: 'Enabled', tone: 'neutral' }
  return { label: 'Healthy', tone: 'good' }
}
