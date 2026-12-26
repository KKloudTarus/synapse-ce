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
  return reasonTexts((claim.blind_constructs ?? []).flatMap((label) => label.startsWith('cpp:unresolved_reference:') ? [label.slice('cpp:unresolved_reference:'.length)] : []))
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
 * Drops each "not reachable" that its own analysis has withdrawn with a later undecided result, as the server does.
 * Expects the oldest first.
 */
function withoutWithdrawn(judgments: Judgment[], claim: (j: Judgment) => Partial<ReachabilityClaim>, publishable: (j: Judgment) => boolean): Judgment[] {
  const undecidedAt = new Map<string, number>()
  for (const [index, j] of judgments.entries()) {
    if (publishable(j) && claim(j).reachable === 'unknown') undecidedAt.set(j.proposedBy, index)
  }
  return judgments.filter((j, index) => !(publishable(j) && claim(j).reachable === 'not_reachable' && (undecidedAt.get(j.proposedBy) ?? -1) > index))
}

/**
 * Drops an undecided result that a verdict or a later run of the same analysis has replaced, by the rule that the
 * server applies: only a publishable judgment replaces another. Expects the oldest first. A scan that no longer finds
 * the call records an unknown result without a reason, which has nothing to show.
 */
export function currentJudgments(all: Judgment[]): Judgment[] {
  const claim = (j: Judgment) => (j.capability === 'reachability' ? (j.claim as Partial<ReachabilityClaim>) : {})
  const undecided = (j: Judgment) => claim(j).reachable === 'unknown'
  // Reachability judgments use the server's evidence threshold for publication.
  const publishable = (j: Judgment) => j.state === 'confirmed' && j.evidenceScore >= 75
  const judgments = withoutWithdrawn(all, claim, publishable)
  const latest = new Map<string, number>()
  let decided = false
  for (const [index, j] of judgments.entries()) {
    if (!publishable(j)) continue
    if (isVerdict(claim(j))) {
      decided = true
      break
    }
    if (undecided(j)) latest.set(j.proposedBy, index)
  }
  return judgments.filter((j, index) => {
    if (j.state === 'proposed') return true
    if (!undecided(j)) return true
    if (decided || (latest.get(j.proposedBy) ?? -1) > index) return false
    return !j.proposedBy.startsWith('system:') || unresolvedReasons(claim(j)).length > 0
  })
}
