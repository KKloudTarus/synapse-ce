import type { ScanResult, Severity } from './types'

export function licenseComponentKey(component: string): string {
  return component.trim().toLowerCase()
}

export function licenseSeverity(category: string): Severity {
  switch (category) {
    case 'proprietary':
      return 'critical'
    case 'copyleft':
      return 'high'
    case 'weak-copyleft':
      return 'medium'
    case 'permissive':
      return 'low'
    default:
      return 'unknown'
  }
}

export function buildLicenseComponentIndex(components: ScanResult['components']) {
  const byName = new Map<string, ScanResult['components'][number][]>()
  for (const component of components) {
    const keys = [component.name, component.version ? `${component.name}@${component.version}` : '']
      .map(licenseComponentKey)
      .filter(Boolean)
    for (const key of keys) {
      const existing = byName.get(key) ?? []
      byName.set(key, [...existing, component])
    }
  }
  return byName
}
