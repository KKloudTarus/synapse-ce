import type {
  CreateEngagementInput,
  Engagement,
  ScopeTarget,
  UploadedSourcePackage,
} from '../types'
import { req } from './client'
import type { EngagementWire, ScopeTargetWire } from './wire'

function createRequest(input: CreateEngagementInput) {
  return {
    name: input.name,
    client: input.client,
    in_scope: input.inScope.map((target) => ({ kind: target.kind, value: target.value })),
    out_of_scope: input.outOfScope.map((target) => ({ kind: target.kind, value: target.value })),
    authorized_from: input.authorizedFrom ?? '',
    authorized_to: input.authorizedTo ?? '',
    timezone: input.timezone ?? '',
    asset_id: input.assetId ?? '',
    assessment_project_id: input.assessmentProjectId ?? '',
  }
}

// The wire shape is `engagementView` in internal/adapter/httpapi/resource_view.go: snake_case,
// with the audit timestamps flattened onto the resource. See ./wire.ts.
function mapEngagement(r: EngagementWire): Engagement {
  const targets = (xs: ScopeTargetWire[] | undefined): ScopeTarget[] =>
    (xs ?? []).map((t) => ({ kind: t?.kind ?? '', value: t?.value ?? '' }))
  return {
    id: r.id ?? '',
    name: r.name ?? '',
    client: r.client ?? '',
    status: r.status ?? '',
    inScope: targets(r.scope?.in_scope),
    outOfScope: targets(r.scope?.out_of_scope),
    authorizedFrom: r.authorized_from ?? null,
    authorizedTo: r.authorized_to ?? null,
    roe: {
      allowedToolClasses: r.roe?.allowed_tool_classes ?? [],
      blackouts: (r.roe?.blackouts ?? []).map((b) => ({ from: b?.from ?? '', to: b?.to ?? '' })),
    },
    liveReconEnabled: r.live_recon_enabled ?? false,
    offensiveRoe: {
      customerContact: r.offensive_roe?.customer_contact ?? '',
      emergencyContact: r.offensive_roe?.emergency_contact ?? '',
      riskCeiling: r.offensive_roe?.risk_ceiling ?? '',
      exclusionsChecked: r.offensive_roe?.exclusions_checked ?? false,
    },
    createdAt: r.created_at ?? null,
    businessAssetId: r.business_asset_id ?? '',
    assessmentProjectId: r.assessment_project_id ?? '',
    requiresExplicitExecutionAuthorization: r.requires_explicit_execution_authorization ?? false,
    // Optional list-view enrichment; stays undefined when the API omits it.
    findingsCount: r.findings_count
      ? {
          total: r.findings_count.total ?? 0,
          critical: r.findings_count.critical ?? 0,
          high: r.findings_count.high ?? 0,
          medium: r.findings_count.medium ?? 0,
          low: r.findings_count.low ?? 0,
        }
      : undefined,
    lastScanDate: r.last_scan_date ?? undefined,
    lastScanStatus: r.last_scan_status ?? undefined,
    lastScanStage: r.last_scan_stage ?? undefined,
    lastScanQueueState: r.last_scan_queue_state ?? undefined,
  }
}

export { mapEngagement }

export function mapUploadedSource(source: any): UploadedSourcePackage {
  return {
    versionId: source.version_id || undefined,
    reusedFromVersionId: source.reused_from_version_id || undefined,
    associatedBy: source.associated_by || undefined,
    associatedAt: source.associated_at ?? null,
    filename: source.filename ?? '',
    size: source.size ?? 0,
    sha256: source.sha256 ?? '',
    target: source.target ?? '',
    uploadedBy: source.uploaded_by ?? '',
    uploadedAt: source.uploaded_at ?? null,
  }
}

// A per-engagement tool credential. The secret value is write-only: it is sealed in the vault on set
// and never returned, so this metadata carries only the name and timestamps.
export interface EngagementCredential {
  name: string
  createdAt: string
  updatedAt: string
}

export const engagementsApi = {
  listEngagements: async (): Promise<Engagement[]> =>
    ((await req('/engagements')) ?? []).map(mapEngagement),

  createEngagement: async (input: CreateEngagementInput, idempotencyKey: string): Promise<Engagement> =>
    mapEngagement(
      await req('/engagements', {
        method: 'POST',
        headers: { 'Idempotency-Key': idempotencyKey },
        body: JSON.stringify(createRequest(input)),
      }),
    ),

  createEngagementFromSource: async (input: CreateEngagementInput, source: File, idempotencyKey: string): Promise<Engagement> => {
    const form = new FormData()
    form.append('metadata', JSON.stringify(createRequest(input)))
    form.append('source', source)
    return mapEngagement(await req('/engagements', {
      method: 'POST',
      headers: { 'Idempotency-Key': idempotencyKey },
      body: form,
    }))
  },

  getEngagement: async (id: string): Promise<Engagement> =>
    mapEngagement(await req(`/engagements/${encodeURIComponent(id)}`)),

  uploadedSource: async (id: string): Promise<UploadedSourcePackage> => {
    const source = await req(`/engagements/${encodeURIComponent(id)}/source`)
    return mapUploadedSource(source)
  },

  updateScope: async (id: string, inScope: ScopeTarget[], outOfScope: ScopeTarget[]): Promise<Engagement> =>
    mapEngagement(
      await req(`/engagements/${encodeURIComponent(id)}/scope`, {
        method: 'PUT',
        body: JSON.stringify({
          in_scope: inScope.map((t) => ({ kind: t.kind, value: t.value })),
          out_of_scope: outOfScope.map((t) => ({ kind: t.kind, value: t.value })),
        }),
      }),
    ),

  setAuthorizationWindow: async (
    id: string,
    authorizedFrom: string,
    authorizedTo: string,
    timezone: string,
  ): Promise<Engagement> =>
    mapEngagement(
      await req(`/engagements/${encodeURIComponent(id)}/authorization-window`, {
        method: 'PUT',
        body: JSON.stringify({ authorized_from: authorizedFrom, authorized_to: authorizedTo, timezone }),
      }),
    ),

  setOffensiveRoE: async (
    id: string,
    roe: {
      customerContact: string
      emergencyContact: string
      riskCeiling: string
      exclusionsChecked: boolean
    },
  ): Promise<Engagement> =>
    mapEngagement(
      await req(`/engagements/${encodeURIComponent(id)}/offensive-roe`, {
        method: 'PUT',
        body: JSON.stringify({
          customer_contact: roe.customerContact,
          emergency_contact: roe.emergencyContact,
          risk_ceiling: roe.riskCeiling,
          exclusions_checked: roe.exclusionsChecked,
        }),
      }),
    ),

  transitionEngagement: async (id: string, status: string): Promise<Engagement> =>
    mapEngagement(
      await req(`/engagements/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      }),
    ),

  setRoE: async (
    id: string,
    allowedToolClasses: string[],
    blackouts: { from: string; to: string }[],
  ): Promise<Engagement> =>
    mapEngagement(
      await req(`/engagements/${encodeURIComponent(id)}/roe`, {
        method: 'PUT',
        body: JSON.stringify({ allowed_tool_classes: allowedToolClasses, blackouts }),
      }),
    ),

  // Per-engagement tool credentials (vault-sealed placeholders resolved only at tool-execution time).
  engagementCredentials: async (id: string): Promise<EngagementCredential[]> =>
    ((await req(`/engagements/${encodeURIComponent(id)}/credentials`)) ?? []).map((c: any) => ({
      name: c?.name ?? '',
      createdAt: c?.created_at ?? '',
      updatedAt: c?.updated_at ?? '',
    })),
  setEngagementCredential: async (id: string, name: string, value: string): Promise<void> => {
    await req(`/engagements/${encodeURIComponent(id)}/credentials`, {
      method: 'POST',
      body: JSON.stringify({ name, value }),
    })
  },
  deleteEngagementCredential: async (id: string, name: string): Promise<void> => {
    await req(`/engagements/${encodeURIComponent(id)}/credentials/${encodeURIComponent(name)}`, { method: 'DELETE' })
  },

  importBundle: async (bundleJSON: string): Promise<Engagement> =>
    mapEngagement(await req('/engagements/import', { method: 'POST', body: bundleJSON })),

  assignEngagementAsset: async (engagementId: string, assetId: string): Promise<void> =>
    req(`/engagements/${encodeURIComponent(engagementId)}/asset`, { method: 'PUT', body: JSON.stringify({ asset_id: assetId }) }),
}
