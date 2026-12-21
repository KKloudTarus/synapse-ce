import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

// Five pieces of text tell a reader whether a stored scan outcome is complete, incomplete or
// unreadable, and whether required-engine coverage is limited. In light mode all five used to read
// at 2.8 to 3.2:1. This measures each one against the surface it is drawn on, in both themes,
// from the stylesheets themselves rather than a copy of their values.

const here = import.meta.dirname
const read = (rel: string) => readFileSync(resolve(here, rel), 'utf8')

const THEME = read('../../styles/theme.css')
const INDEX = read('../../index.css')
const TAILWIND = readFileSync(createRequire(import.meta.url).resolve('tailwindcss/theme.css'), 'utf8')

const DARK_START = THEME.indexOf('.dark-mode {')
const THEME_LIGHT = THEME.slice(0, DARK_START)
const THEME_DARK = THEME.slice(DARK_START)

function cssBlock(css: string, marker: string): string {
  const start = css.indexOf(marker)
  expect(start, `missing block ${marker}`).toBeGreaterThan(-1)
  const open = css.indexOf('{', start)
  return css.slice(open, css.indexOf('\n}', open))
}

const INDEX_LIGHT = cssBlock(INDEX, '@theme {')
const INDEX_DARK = cssBlock(INDEX, ":root[data-theme='dark']")

type RGB = [number, number, number]

function declared(scope: string, name: string): string | undefined {
  const escaped = name.replace(/[-/\\^$*+?.()|[\]{}]/g, '\\$&')
  return new RegExp(`--color-${escaped}:\\s*([^;]+);`).exec(scope)?.[1].trim()
}

/** Linear sRGB from an oklch() value, clamped to the sRGB gamut. */
function oklch(value: string): RGB {
  const [l, c, h] = value
    .replace(/oklch\(|\)/g, '')
    .split(/\s+/)
    .map((part, i) => (part === 'none' ? 0 : i === 0 && part.endsWith('%') ? parseFloat(part) / 100 : parseFloat(part)))
  const a = c * Math.cos((h * Math.PI) / 180)
  const b = c * Math.sin((h * Math.PI) / 180)
  const l_ = (l + 0.3963377774 * a + 0.2158037573 * b) ** 3
  const m_ = (l - 0.1055613458 * a - 0.0638541728 * b) ** 3
  const s_ = (l - 0.0894841775 * a - 1.291485548 * b) ** 3
  const clamp = (v: number) => Math.min(1, Math.max(0, v))
  return [
    clamp(4.0767416621 * l_ - 3.3077115913 * m_ + 0.2309699292 * s_),
    clamp(-1.2684380046 * l_ + 2.6097574011 * m_ - 0.3413193965 * s_),
    clamp(-0.0041960863 * l_ - 0.7034186147 * m_ + 1.707614701 * s_),
  ]
}

const toLinear = (channel: number) => {
  const s = channel / 255
  return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4
}
const toEncoded = (linear: number) => (linear <= 0.0031308 ? linear * 12.92 : 1.055 * linear ** (1 / 2.4) - 0.055)

/** Resolves a value to linear sRGB, following var() through the stylesheets. */
function color(value: string, scopes: string[]): RGB {
  const ref = /^var\(--color-([\w-]+)\)$/.exec(value)
  if (ref) return tokenColor(ref[1], scopes)
  if (value.startsWith('oklch(')) return oklch(value)
  const hex = /^#([0-9a-fA-F]{6})$/.exec(value)
  if (hex) return [0, 2, 4].map((i) => toLinear(parseInt(hex[1].slice(i, i + 2), 16))) as RGB
  const rgb = /^rgb\((\d+)\s+(\d+)\s+(\d+)\)$/.exec(value)
  if (rgb) return [1, 2, 3].map((i) => toLinear(Number(rgb[i]))) as RGB
  throw new Error(`cannot resolve colour value ${value}`)
}

function tokenColor(name: string, scopes: string[]): RGB {
  for (const scope of scopes) {
    const value = declared(scope, name)
    if (value) return color(value, scopes)
  }
  throw new Error(`missing --color-${name}`)
}

/** A translucent fill composited over an opaque surface, in encoded sRGB as a browser blends. */
function over(fill: RGB, alpha: number, base: RGB): RGB {
  return [0, 1, 2].map((i) => {
    const mixed = toEncoded(fill[i]) * alpha + toEncoded(base[i]) * (1 - alpha)
    return mixed <= 0.04045 ? mixed / 12.92 : ((mixed + 0.055) / 1.055) ** 2.4
  }) as RGB
}

const luminance = ([r, g, b]: RGB) => 0.2126 * r + 0.7152 * g + 0.0722 * b
function contrast(fg: RGB, bg: RGB): number {
  const [hi, lo] = [luminance(fg), luminance(bg)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

const AA_NORMAL_TEXT = 4.5

const THEMES = [
  { name: 'light', theme: [THEME_LIGHT, TAILWIND], index: [INDEX_LIGHT] },
  { name: 'dark', theme: [THEME_DARK, THEME_LIGHT, TAILWIND], index: [INDEX_DARK, INDEX_LIGHT] },
] as const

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
