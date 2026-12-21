// Shared rules for source package uploads, used by both the Assessment
// creation form and the Re-test source choice. The server repeats every check;
// these only keep the forms consistent and explain a rejection early.

const KIB = 1024
const MIB = KIB * KIB

/** Largest source archive the API accepts. */
export const MAX_SOURCE_BYTES = 512 * MIB

const ARCHIVE_NAME = /\.(zip|tar|tar\.gz|tgz)$/i

export function isSourceArchiveName(name: string): boolean {
  return ARCHIVE_NAME.test(name)
}

/** Whether a selected file is within the accepted size range (non-empty, at most 512 MiB). */
export function isSourceArchiveSizeAllowed(bytes: number): boolean {
  return bytes > 0 && bytes <= MAX_SOURCE_BYTES
}

/**
 * Formats a selected file size for display. Sizes that round up to fewer than
 * 1024 KiB are shown in whole KiB, so a small non-empty archive never reads as
 * zero; larger sizes are shown in MiB with one decimal.
 */
export function formatFileSize(bytes: number): string {
  if (!(bytes > 0)) return '0 KiB'
  const kib = Math.ceil(bytes / KIB)
  if (kib < KIB) return `${kib} KiB`
  return `${(bytes / MIB).toFixed(1)} MiB`
}
