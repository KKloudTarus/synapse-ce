import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { gradeTone } from '../components/codequality/qualityPresentation'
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

  /** The colours of a class list, resolved the way the stylesheet names them. */
  const classColour = (classes: string, kind: 'bg' | 'text') => {
    const name = new RegExp(`(?:^| )${kind}-([\\w-]+)`).exec(classes)![1]
    return token(name.startsWith('utility-') ? name : `${kind}-${name}`)
  }

  it.each(['A', 'B', 'C', 'D', 'E', '?'] as const)('reads the grade %s badge', (grade) => {
    const tone = gradeTone(grade)
    expect(tone, 'a dark: step would turn the utility colour back').not.toContain('dark:')
    const ratio = contrast(classColour(tone, 'text'), classColour(tone, 'bg'))
    expect(ratio, `grade ${grade} is ${ratio.toFixed(2)}:1`).toBeGreaterThanOrEqual(AA_NORMAL_TEXT)
  })

  it('reads the finding count of a code line at rest, hovered and selected', () => {
    const workspace = read('../components/codequality/ProjectCodeWorkspace/index.tsx')
    expect(workspace).toContain("'bg-error-solid text-white ring-2")
    expect(workspace).toContain("'bg-error-primary/20 text-error-primary ring-1 ring-inset ring-error-primary/40 hover:bg-error-solid hover:text-white'")
    const rest = over(token('bg-error-primary'), 0.2, token('bg-primary'))
    for (const [text, surface] of [[token('text-error-primary'), rest], [token('text-white'), token('bg-error-solid')]] as const) {
      expect(contrast(text, surface)).toBeGreaterThanOrEqual(AA_NORMAL_TEXT)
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

it('gives every grade its own look', () => {
  const tones = (['A', 'B', 'C', 'D', 'E', '?'] as const).map(gradeTone)
  expect(new Set(tones).size).toBe(tones.length)
})

it('uses the measured hover on Activity rows, and none on gate cards that do nothing', () => {
  const view = read('../components/codequality/ProjectActivityView.tsx')
  expect(view).toContain('hover:bg-primary/60')
  const evidence = read('../components/codequality/qualityPresentation.tsx')
  for (const source of [view, evidence]) expect(source).not.toMatch(/hover:bg-(success|error|warning)-/)
})
