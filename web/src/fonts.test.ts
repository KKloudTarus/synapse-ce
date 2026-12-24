import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const read = (path: string) => readFileSync(resolve(process.cwd(), path), 'utf8')

// The console's security policy allows its own origin only, so anything the page asks another host
// for is refused and logged as an error in the browser.
describe('console fonts', () => {
  it('asks no other host for anything in the page shell', () => {
    expect(read('index.html')).not.toMatch(/(?:https?:)?\/\/[a-z0-9.-]+\.[a-z]{2,}/i)
  })

  it.each([
    ['@fontsource-variable/inter', 'Inter Variable', '--font-sans', 'Inter-OFL.txt'],
    ['@fontsource-variable/jetbrains-mono', 'JetBrains Mono Variable', '--font-mono', 'JetBrainsMono-OFL.txt'],
  ])('ships %s with its licence and uses it', (pkg, family, token, licence) => {
    expect(read('src/main.tsx')).toContain(`import '${pkg}'`)
    expect(read(`node_modules/${pkg}/index.css`)).toContain(`font-family: '${family}'`)
    expect(read('src/index.css')).toMatch(new RegExp(`${token}: "${family}"`))
    expect(read('src/styles/theme.css')).toContain(`"${family}"`)
    expect(read(`public/licenses/${licence}`)).toContain('SIL Open Font License')
  })
})
