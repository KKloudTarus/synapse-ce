import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { AA_NORMAL_TEXT, contrast, over, THEMES, tokenColor, type RGB } from '../../test/contrast'

// Five pieces of text tell a reader whether a stored scan outcome is complete, incomplete or
// unreadable, and whether required-engine coverage is limited. In light mode all five used to read
// at 2.8 to 3.2:1. This measures each one against the surface it is drawn on, in both themes,
// from the stylesheets themselves rather than a copy of their values.

const read = (rel: string) => readFileSync(resolve(import.meta.dirname, rel), 'utf8')

describe('stored scan outcome contrast', () => {
  it.each(THEMES.map((t) => t.name))('clears AA for every status role in %s mode', (name) => {
    const t = THEMES.find((x) => x.name === name)!
    const theme = (token: string) => tokenColor(token, [...t.theme])
    const index = (token: string) => tokenColor(token, [...t.index])

    // The stored outcome sits in a Card (bg-primary); the index card token covers older surfaces.
    const surfaces: Record<string, RGB> = { 'bg-primary': theme('bg-primary'), card: index('card') }

    for (const [surfaceName, surface] of Object.entries(surfaces)) {
      const roles: { role: string; fg: RGB; bg: RGB }[] = [
        { role: 'required coverage title', fg: theme('text-warning-primary'), bg: theme('bg-warning-primary') },
        { role: 'coverage explanation', fg: theme('text-warning-primary'), bg: theme('bg-warning-primary') },
        { role: 'unreadable record', fg: index('hightext'), bg: over(index('high'), 0.1, surface) },
        { role: 'incomplete badge', fg: theme('text-warning-primary'), bg: over(theme('bg-warning-primary'), 0.1, surface) },
        { role: 'complete badge', fg: theme('utility-green-700'), bg: over(theme('bg-success-primary'), 0.1, surface) },
      ]
      for (const { role, fg, bg } of roles) {
        const ratio = contrast(fg, bg)
        expect(ratio, `${name} ${role} on ${surfaceName} is ${ratio.toFixed(3)}:1`).toBeGreaterThanOrEqual(AA_NORMAL_TEXT)
      }
    }
  })

  it('draws each role with the token the measurement above checks', () => {
    const ui = read('../../components/ui.tsx')
    const start = ui.indexOf('export function ErrorState')
    const errorState = ui.slice(start, ui.indexOf('\nexport ', start + 1))
    expect(errorState).toMatch(/bg-high\/10[^']*text-hightext/)
    expect(errorState).not.toMatch(/text-high\b(?!text)/)
    expect(errorState).toContain('wrap-anywhere')

    const dast = read('./DASTTab.tsx')
    expect(dast).toMatch(/INCOMPLETE_TONE = 'bg-warning-primary\/10 text-warning-primary /)
    expect(dast).toMatch(/COMPLETE_TONE = 'bg-success-primary\/10 text-utility-green-700 /)

    const scan = read('./ScanPanel.tsx')
    const coverage = scan.slice(scan.indexOf('engineCoverage.status !== \'complete\''))
    expect(coverage).toMatch(/bg-warning-primary p-3 text-xs text-warning-primary/)
  })
})
