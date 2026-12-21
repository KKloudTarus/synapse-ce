import type { NotificationChannel, NotificationDelivery } from '../../lib/api'

export interface Health {
  label: string
  tone: 'good' | 'warning' | 'danger' | 'neutral'
}

/** A missing channel catalog says nothing about operator restrictions. */
export function operatorDisabled(type: string, types: string[] | null): boolean {
  return types !== null && !types.includes(type)
}

/** Omit history when it was never requested. Null means the request failed. */
export function channelHealth(channel: NotificationChannel, types: string[] | null, deliveries?: NotificationDelivery[] | null): Health {
  if (operatorDisabled(channel.type, types)) return { label: 'Disabled by operator', tone: 'warning' }
  if (!channel.enabled) return { label: 'Disabled', tone: 'neutral' }
  if (channel.health?.state === 'paused') return { label: 'Paused · Not sending', tone: 'danger' }
  if (deliveries === undefined) return { label: 'Enabled', tone: 'neutral' }
  if (deliveries === null) return { label: 'History unavailable', tone: 'neutral' }
  const latest = deliveries.find((delivery) => delivery.state !== 'cancelled')
  if (!latest) return { label: 'No deliveries yet', tone: 'neutral' }
  if (latest.state === 'delivered') return { label: 'Healthy', tone: 'good' }
  if (latest.state === 'dead_letter') return { label: 'Failing', tone: 'danger' }
  if (latest.state === 'retrying') return { label: 'Retrying', tone: 'warning' }
  return { label: 'Pending', tone: 'neutral' }
}
