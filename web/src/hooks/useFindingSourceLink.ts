import { api } from '../lib/api'
import { findingPosition, projectCodePath } from '../lib/projectCodeNavigation'
import type { FindingPosition } from '../lib/types'
import { useFetch } from './useFetch'

export interface LocatedFinding {
  ruleKey: string
  location: string
  sourceLocation?: FindingPosition
  lastSeenAnalysisId: string
}

/**
 * The Code page at the line of a finding, in the analysis that last saw it. Null until that analysis has
 * returned the line, so a link is only offered for source that can be opened. The analysis record alone
 * cannot tell: it still lists files whose retention period has ended.
 */
export function useFindingSourceLink(projectKey: string, finding: LocatedFinding, branch: string | null): string | null {
  const position = findingPosition(finding)
  const analysisId = finding.lastSeenAnalysisId
  const file = position?.file ?? ''
  const line = position?.startLine ?? 0
  const { data } = useFetch(
    (signal) => api.projectCodeFile(projectKey, analysisId, file, line, signal, line),
    { enabled: position !== null && analysisId !== '', deps: [projectKey, analysisId, file, line] },
  )
  if (!data || data.analysisId !== analysisId || data.file.path !== file || !data.lines.some((item) => item.number === line)) return null
  const marker = data.findings.find((item) => item.ruleKey === finding.ruleKey && item.location.startLine === line)
  // A secret found in the Git history names a line of an old commit, not of the scanned source.
  if (marker && /^secret:.*:history(:|$)/.test(marker.id)) return null
  return projectCodePath(projectKey, { analysisId, path: file, view: 'source', line, findingId: marker?.id ?? null }, branch ?? '')
}
