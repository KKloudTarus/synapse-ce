import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { AA_NORMAL_TEXT, contrast, over, THEMES, tokenColor } from '../test/contrast'

const read = (rel: string) => readFileSync(resolve(import.meta.dirname, rel), 'utf8')

describe.each(THEMES.map((t) => [t.name, t] as const))('status text in the %s theme', (_, t) => {
  const token = (name: string) => tokenColor(name, [...t.theme])

  it.each(['success', 'error', 'warning'])('reads %s text on its own tint and on the page', (status) => {
    const text = token(`text-${status}-primary`)
    for (const surface of [`bg-${status}-primary`, 'bg-primary', 'bg-secondary']) {
      const ratio = contrast(text, token(surface))
      expect(ratio, `${status} on ${surface} is ${ratio.toFixed(2)}:1`).toBeGreaterThanOrEqual(AA_NORMAL_TEXT)
    }
  })

  // An Activity row mixes its tint with the page background while the pointer is on it.
  it.each(['success', 'error', 'warning'])('reads every text of a hovered %s row', (status) => {
    const hovered = over(token('bg-primary'), 0.6, token(`bg-${status}-primary`))
    for (const text of ['text-primary', 'text-secondary', 'text-tertiary']) {
      for (const surface of [hovered, token(`bg-${status}-primary`)]) {
        const ratio = contrast(token(text), surface)
        expect(ratio, `${text} on ${status} is ${ratio.toFixed(2)}:1`).toBeGreaterThanOrEqual(AA_NORMAL_TEXT)
      }
    }
  })
})

it('uses the measured hover on Activity rows, and none on gate cards that do nothing', () => {
  const view = read('../components/codequality/ProjectActivityView.tsx')
  expect(view).toContain('hover:bg-primary/60')
  const evidence = read('../components/codequality/qualityPresentation.tsx')
  for (const source of [view, evidence]) expect(source).not.toMatch(/hover:bg-(success|error|warning)-/)
})
