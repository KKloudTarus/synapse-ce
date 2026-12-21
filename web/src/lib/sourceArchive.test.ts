import { describe, expect, it } from 'vitest'
import { MAX_SOURCE_BYTES, formatFileSize, isSourceArchiveName, isSourceArchiveSizeAllowed } from './sourceArchive'

describe('formatFileSize', () => {
  it.each([
    [1, '1 KiB'],
    [1023, '1 KiB'],
    [1024, '1 KiB'],
    [1025, '2 KiB'],
    [52_428, '52 KiB'],
    [52_429, '52 KiB'],
    [1024 * 1024 - 1, '1.0 MiB'],
    [1024 * 1024, '1.0 MiB'],
    [5 * 1024 * 1024 + 512 * 1024, '5.5 MiB'],
    [MAX_SOURCE_BYTES, '512.0 MiB'],
  ])('formats %i bytes as %s', (bytes, expected) => {
    expect(formatFileSize(bytes)).toBe(expected)
  })

  it('never shows a non-empty file as zero', () => {
    for (let bytes = 1; bytes <= 1024 * 1024; bytes += 997) {
      expect(formatFileSize(bytes)).not.toMatch(/^0(\.0)? /)
    }
  })

  it('shows zero or invalid sizes as 0 KiB', () => {
    expect(formatFileSize(0)).toBe('0 KiB')
    expect(formatFileSize(-1)).toBe('0 KiB')
    expect(formatFileSize(Number.NaN)).toBe('0 KiB')
  })
})

describe('source archive limits', () => {
  it.each([
    [0, false],
    [1, true],
    [MAX_SOURCE_BYTES, true],
    [MAX_SOURCE_BYTES + 1, false],
  ])('size %i allowed: %s', (bytes, allowed) => {
    expect(isSourceArchiveSizeAllowed(bytes)).toBe(allowed)
  })

  it.each([
    ['source.zip', true],
    ['source.TAR', true],
    ['source.tar.gz', true],
    ['source.tgz', true],
    ['source.zip.exe', false],
    ['source.rar', false],
  ])('name %s accepted: %s', (name, accepted) => {
    expect(isSourceArchiveName(name)).toBe(accepted)
  })
})
