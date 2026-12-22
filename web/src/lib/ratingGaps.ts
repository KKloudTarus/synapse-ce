import type { RatingCheckOutcome, RatingGap } from './types'

const RATING_DIMENSIONS: readonly RatingGap['dimension'][] = ['security', 'reliability', 'maintainability']
const RATING_CHECK_STATUSES: readonly RatingCheckOutcome['status'][] = ['completed', 'unavailable', 'failed', 'not_requested']

// mapRatingGaps keeps only well-formed gaps. A gap with an unknown dimension is dropped; a check with an
// unknown status reads as unavailable, so an unrecognised outcome never lets a grade look fully supported.
export function mapRatingGaps(value: unknown): RatingGap[] {
  if (!Array.isArray(value)) return []
  const out: RatingGap[] = []
  for (const raw of value as any[]) {
    const dimension = raw?.dimension
    if (!RATING_DIMENSIONS.includes(dimension)) continue
    const missing: RatingCheckOutcome[] = (Array.isArray(raw?.missing) ? raw.missing : [])
      .filter((m: any) => typeof m?.check === 'string' && m.check !== '')
      .map((m: any) => ({
        check: m.check,
        status: RATING_CHECK_STATUSES.includes(m.status) ? m.status : 'unavailable',
        reason: typeof m.reason === 'string' ? m.reason : '',
      }))
    if (missing.length > 0) out.push({ dimension, missing })
  }
  return out
}

/** mapCheckNames keeps the check names of a list the server omits when it is empty. */
export function mapCheckNames(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((name) => typeof name === 'string' && name !== '') : []
}
