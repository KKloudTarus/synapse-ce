import { describe, expect, it } from 'vitest'
import { formatSize } from './format'

describe('formatSize', () => {
  it('shows whole KiB below one MiB, never 0 KiB', () => {
    expect(formatSize(1)).toBe('1 KiB')
    expect(formatSize(52428)).toBe('52 KiB')
    expect(formatSize(52429)).toBe('52 KiB')
  })

  it('shows one decimal place in MiB from one MiB up', () => {
    expect(formatSize(1024 * 1024)).toBe('1.0 MiB')
    expect(formatSize(512 * 1024 * 1024)).toBe('512.0 MiB')
  })
})
