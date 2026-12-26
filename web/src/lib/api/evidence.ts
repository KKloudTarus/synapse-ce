import type { EvidenceItem, EvidenceLedger } from '../types'
import { ApiError, blobDownload, newIdempotencyKey, req } from './client'

function mapEvidenceItem(r: any): EvidenceItem {
  return {
    id: r.ID ?? '',
    kind: r.Kind ?? '',
    contentBase64: r.Content ?? '',
    hash: r.Hash ?? '',
    previousHash: r.PreviousHash ?? '',
    storageRef: r.StorageRef ?? '',
    createdBy: r.CreatedBy ?? '',
    createdAt: r.CreatedAt ?? null,
    imported: r.Imported === true,
  }
}

// ReportType is the deliverable variant. Empty = sca default.
export type ReportType = 'sca' | 'external' | 'internal' | 'retest'

// Options for the report builder. Empty arrays/title mean "everything" /
// the type default – they are only narrowing filters server-side.
export interface ReportBuildOptions {
  type?: ReportType
  sections?: string[]
  statuses?: string[]
  title?: string
}

export const evidenceApi = {
  evidence: async (
    engagementId: string,
  ): Promise<{ intact: boolean; verified: number; head: string; attestation?: { key_id: string; algorithm: string } } | null> => {
    try {
      const r = await req(`/engagements/${encodeURIComponent(engagementId)}/evidence`)
      return {
        intact: r.intact ?? true,
        verified: r.verified ?? 0,
        head: r.head ?? '',
        attestation: r.attestation ? { key_id: r.attestation.key_id, algorithm: r.attestation.algorithm } : undefined,
      }
    } catch (error) {
      // No ledger yet answers 404 and is a real "nothing recorded" answer. Every other failure
      // means the chain could not be checked, which is not the same as a chain that is intact, so
      // it reaches the caller instead of being flattened into null.
      if (error instanceof ApiError && error.status === 404) return null
      throw error
    }
  },

  evidenceLedger: async (engagementId: string): Promise<EvidenceLedger> => {
    const r = await req(`/engagements/${encodeURIComponent(engagementId)}/evidence`)
    return {
      items: (r.items ?? []).map(mapEvidenceItem),
      // Only an explicit boolean true is a verified chain. A missing, null or non-boolean verdict
      // is never read as intact; intactReported tells "not reported" apart from "failed".
      intact: r.intact === true,
      intactReported: typeof r.intact === 'boolean',
      head: r.head ?? '',
      verified: r.verified ?? 0,
      error: r.error ?? '',
    }
  },

  // idempotencyKey identifies one capture attempt. Reuse it only to retry the same engagement and
  // data after a lost response; the server returns the original link instead of a second record.
  captureEvidence: async (
    engagementId: string,
    kind: string,
    filename: string,
    note: string,
    contentBase64: string,
    idempotencyKey: string = newIdempotencyKey(),
  ): Promise<EvidenceItem> =>
    mapEvidenceItem(
      await req(`/engagements/${encodeURIComponent(engagementId)}/evidence`, {
        method: 'POST',
        headers: { 'Idempotency-Key': idempotencyKey },
        body: JSON.stringify({ kind, filename, note, content_base64: contentBase64 }),
      }),
    ),

  downloadArtifact: async (engagementId: string, sha: string, filename: string): Promise<void> => {
    const id = encodeURIComponent(engagementId)
    await blobDownload(`/api/v1/engagements/${id}/evidence/${encodeURIComponent(sha)}`, filename || `${sha.slice(0, 12)}.bin`)
  },

  downloadExport: async (engagementId: string, format: 'sarif' | 'openvex' | 'spdx' | 'spdx-2.3' | 'cyclonedx'): Promise<void> => {
    const id = encodeURIComponent(engagementId)
    const legacySPDX = format === 'spdx-2.3'
    const endpoint = legacySPDX ? 'spdx?version=2.3' : format
    const extension = legacySPDX ? 'spdx' : format
    await blobDownload(`/api/v1/engagements/${id}/export/${endpoint}`, `synapse-${engagementId}.${extension}.json`)
  },

  downloadReport: async (engagementId: string): Promise<void> => {
    const id = encodeURIComponent(engagementId)
    await blobDownload(`/api/v1/engagements/${id}/report.pdf`, `synapse-${engagementId}-report.pdf`)
  },

  downloadBundle: async (engagementId: string): Promise<void> => {
    const id = encodeURIComponent(engagementId)
    await blobDownload(`/api/v1/engagements/${id}/bundle`, `synapse-${engagementId}-bundle.json`)
  },

  downloadReportDoc: async (
    engagementId: string,
    format: 'html' | 'docx',
    opts: ReportBuildOptions = {},
  ): Promise<void> => {
    const id = encodeURIComponent(engagementId)
    const q = new URLSearchParams()
    if (opts.type && opts.type !== 'sca') q.set('type', opts.type)
    for (const s of opts.sections ?? []) q.append('section', s)
    for (const s of opts.statuses ?? []) q.append('status', s)
    if (opts.title?.trim()) q.set('title', opts.title.trim())
    const qs = q.toString()
    await blobDownload(
      `/api/v1/engagements/${id}/report.${format}${qs ? `?${qs}` : ''}`,
      `synapse-${engagementId}-report.${format}`,
    )
  },
}
