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
