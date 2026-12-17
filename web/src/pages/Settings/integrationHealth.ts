import type { Integration, IntegrationOperation } from '../../lib/types'

export function hasCurrentSuccessfulTest(integration: Integration, operations: IntegrationOperation[]) {
  return operations.some((operation) =>
    operation.type === 'test' && operation.state === 'succeeded' && operation.integrationId === integration.id &&
    operation.connectionRevision === integration.connectionRevision && operation.credentialRevision === integration.credentialRevision,
  )
}

export function testHistoryIncomplete(operations: IntegrationOperation[]) {
  // listIntegrationOperations returns up to 50 entries without a total or next-page marker.
  return operations.length >= 50 || operations.some((operation) =>
    operation.type === 'test' && operation.state === 'succeeded' &&
    (operation.connectionRevision === undefined || operation.credentialRevision === undefined),
  )
}
