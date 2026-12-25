import type { AssetReachability, Judgment, ReachabilityClaim } from './types'

// The reason codes of a call that the scanner saw but could not tie to a function.
const UNRESOLVED_REASONS = new Map(Object.entries({
  unknown_receiver_type: 'The source calls a member of this name on a value of unknown type.',
  using_namespace_only: 'The source calls this name without its namespace, after a using-directive.',
  chained_member: 'The source calls a member of this name through another member.',
  unqualified_call: 'The source calls this name without naming its library.',
}))

function reasonTexts(codes: string[]): string[] {
  return [...new Set(codes)].flatMap((code) => UNRESOLVED_REASONS.get(code) ?? [])
}

/** Why the claim is undecided, or an empty list for any other claim. */
export function unresolvedReasons(claim: Partial<ReachabilityClaim>): string[] {
  if (claim.reachable !== 'unknown') return []
  return reasonTexts((claim.blind_constructs ?? []).flatMap((label) => label.split(':unresolved_reference:').slice(1)))
}

/** The reachability of a finding on the asset page, in one line. */
export function assetReachabilityText(r: AssetReachability): string {
  const reasons = reasonTexts(r.reasons ?? [])
  if (reasons.length > 0) return `undecided (${r.tier}). ${reasons.join(' ')}`
  return `${r.state} (${r.tier})${r.status ? ` · ${r.status}` : ''}`
}

// The server counts a "not reachable" as a verdict only when the analysis covered everything.
function isVerdict(claim: Partial<ReachabilityClaim>): boolean {
  if (claim.reachable !== 'not_reachable') return claim.reachable !== undefined && claim.reachable !== 'unknown'
  const covered = !claim.blind_constructs?.length && !claim.unknown_symbols?.length
  return covered && (claim.tier === 'tier-1' || (claim.tier === 'tier-2' && claim.entrypoints_present === true))
}

/**
 * Drops an undecided result that a verdict or a later run of the same analysis has replaced, by the rule that the
 * server applies: only a confirmed judgment replaces another. Expects the oldest first. A scan that no longer finds
 * the call records an unknown result without a reason, which has nothing to show.
 */
export function currentJudgments(judgments: Judgment[]): Judgment[] {
  const claim = (j: Judgment) => (j.capability === 'reachability' ? (j.claim as Partial<ReachabilityClaim>) : {})
  const undecided = (j: Judgment) => claim(j).reachable === 'unknown'
  const confirmed = (j: Judgment) => j.state === 'confirmed'
  const decided = judgments.some((j) => confirmed(j) && isVerdict(claim(j)))
  return judgments.filter((j, index) => {
    if (!undecided(j)) return true
    if (decided || judgments.slice(index + 1).some((later) => confirmed(later) && undecided(later) && later.proposedBy === j.proposedBy)) return false
    return !j.proposedBy.startsWith('system:') || unresolvedReasons(claim(j)).length > 0
  })
}
