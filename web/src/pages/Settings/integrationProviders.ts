import type { Health } from './channelHealth'
import type { Integration, IntegrationOperation, IntegrationProviderDescriptor } from '../../lib/types'

export type ProviderGroup = 'ci' | 'documentation' | 'ticketing'

export function providerGroup(provider?: IntegrationProviderDescriptor): ProviderGroup {
  if (provider?.capabilities.includes('tickets')) return 'ticketing'
  if (provider?.capabilities.includes('documents')) return 'documentation'
  return 'ci'
}

export const TERMINAL_STATES = new Set(['succeeded', 'partial', 'failed', 'cancelled'])

export function matchesCurrentOperationRevision(operation: IntegrationOperation | undefined, integration: Integration) {
  return operation?.integrationId === integration.id &&
    operation.connectionRevision === integration.connectionRevision &&
    operation.credentialRevision === integration.credentialRevision
}

/** Operations are ordered newest first. A partial poll cannot refresh stale data. */
export function ciHealth(integration: Integration, operations: IntegrationOperation[], now = Date.now(), supportsPoll = true): Health {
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
  if (!supportsPoll && latest?.state !== 'succeeded') return { label: 'Enabled', tone: 'neutral' }
  return { label: 'Healthy', tone: 'good' }
}

export function operationLabel(type: IntegrationOperation['type']) {
  return type === 'test' ? 'Connection test' : type === 'discover' ? 'Discovery' : 'Poll'
}

const endpointExamples: Record<string, string> = {
  'azure-boards': 'https://dev.azure.com/organization/project',
  'azure-pipelines': 'https://dev.azure.com/organization/project',
  bitbucket: 'https://bitbucket.org',
  'confluence-cloud': 'https://example.atlassian.net',
  'confluence-dc': 'https://confluence.example.com',
  github: 'https://github.com',
  'github-issues': 'https://github.com',
  gitlab: 'https://gitlab.com',
  'gitlab-issues': 'https://gitlab.com',
  'google-drive': 'https://www.googleapis.com',
  jenkins: 'https://jenkins.example.com',
  'jira-cloud': 'https://example.atlassian.net',
  'jira-dc': 'https://jira.example.com',
  linear: 'https://api.linear.app/graphql',
  notion: 'https://api.notion.com',
  onedrive: 'https://tenant-my.sharepoint.com/personal/service_account',
  's3-compatible': 'https://s3.eu-west-1.amazonaws.com',
  servicenow: 'https://instance.service-now.com',
  sharepoint: 'https://tenant.sharepoint.com/sites/security',
}

export function endpointExample(provider: string) {
  return Object.hasOwn(endpointExamples, provider) ? endpointExamples[provider] : 'https://example.com'
}
