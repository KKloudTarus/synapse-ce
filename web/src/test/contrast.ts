import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'

// Measures WCAG contrast from the stylesheets themselves rather than a copy of their values.

const here = import.meta.dirname
const read = (rel: string) => readFileSync(resolve(here, rel), 'utf8')

const THEME = read('../styles/theme.css')
const INDEX = read('../index.css')
const TAILWIND = readFileSync(createRequire(import.meta.url).resolve('tailwindcss/theme.css'), 'utf8')

const DARK_START = THEME.indexOf('.dark-mode {')
const THEME_LIGHT = THEME.slice(0, DARK_START)
const THEME_DARK = THEME.slice(DARK_START)

function cssBlock(css: string, marker: string): string {
  const start = css.indexOf(marker)
  if (start < 0) throw new Error(`missing block ${marker}`)
  const open = css.indexOf('{', start)
  return css.slice(open, css.indexOf('\n}', open))
}

const INDEX_LIGHT = cssBlock(INDEX, '@theme {')
const INDEX_DARK = cssBlock(INDEX, ":root[data-theme='dark']")

export type RGB = [number, number, number]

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

export function tokenColor(name: string, scopes: string[]): RGB {
  for (const scope of scopes) {
    const value = declared(scope, name)
    if (value) return color(value, scopes)
  }
  throw new Error(`missing --color-${name}`)
}

/** A translucent fill composited over an opaque surface, in encoded sRGB as a browser blends. */
export function over(fill: RGB, alpha: number, base: RGB): RGB {
  return [0, 1, 2].map((i) => {
    const mixed = toEncoded(fill[i]) * alpha + toEncoded(base[i]) * (1 - alpha)
    return mixed <= 0.04045 ? mixed / 12.92 : ((mixed + 0.055) / 1.055) ** 2.4
  }) as RGB
}

const luminance = ([r, g, b]: RGB) => 0.2126 * r + 0.7152 * g + 0.0722 * b
export function contrast(fg: RGB, bg: RGB): number {
  const [hi, lo] = [luminance(fg), luminance(bg)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

export const AA_NORMAL_TEXT = 4.5

export const THEMES = [
  { name: 'light', theme: [THEME_LIGHT, TAILWIND], index: [INDEX_LIGHT] },
  { name: 'dark', theme: [THEME_DARK, THEME_LIGHT, TAILWIND], index: [INDEX_DARK, INDEX_LIGHT] },
] as const
