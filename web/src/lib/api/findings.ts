import type {
  Finding,
  FindingComment,
  ImportedFinding,
  ObservationBinding,
  Retest,
  RetestOutcome,
  SLAAssessment,
  SLAEvent,
  SLATransitionInput,
  SLAView,
} from '../types'
import { req } from './client'

// Wire shape is importedFindingPayload in internal/adapter/httpapi/sarif_handler.go: snake_case.
export function mapImportedFinding(r: any): ImportedFinding {
  return {
    id: r.id ?? '',
    findingId: r.finding_id ?? '',
    // A server that predates the binding record sends no field. Defaulting to 'candidate' when a link
    // exists is the honest read: nothing proves a person approved it.
    binding: (r.binding ?? (r.finding_id ? 'candidate' : 'none')) as ImportedFinding['binding'],
    approvedFindingId: r.approved_finding_id ?? '',
    bindingVersion: r.binding_version ?? 0,
    severity: (r.severity ?? 'unknown') as ImportedFinding['severity'],
    title: r.title ?? '',
    message: r.message ?? '',
    path: r.path ?? '',
    startLine: r.start_line ?? 0,
    startColumn: r.start_column ?? 0,
    logicalName: r.logical_name ?? '',
    suppressedByTool: r.suppressed_by_tool ?? false,
    fingerprint: r.fingerprint ?? '',
    external: r.external ?? true,
    canSelfPromote: r.can_self_promote ?? false,
    tool: r.tool ?? '',
    toolVersion: r.tool_version ?? '',
    rule: r.rule ?? '',
    sourceDigest: r.source_digest ?? '',
    ingestedBy: r.ingested_by ?? '',
    ingestedAt: r.ingested_at ?? '',
    image: r.image
      ? {
          platform: r.image.platform ?? '',
          digest: r.image.digest ?? '',
          indexDigest: r.image.index_digest ?? '',
          indexPlatform: r.image.index_platform ?? '',
        }
      : null,
  }
}

export function mapObservationBinding(r: any): ObservationBinding {
  return {
    id: r.id ?? '',
    scope: r.scope ?? '',
    externalIdentity: r.external_identity ?? '',
    findingId: r.finding_id ?? '',
    observationId: r.observation_id ?? '',
    version: r.version ?? 0,
    decidedBy: r.decided_by ?? '',
    reason: r.reason ?? '',
    decidedAt: r.decided_at ?? '',
    supersededAt: r.superseded_at ?? '',
    current: r.current ?? false,
    orphaned: r.orphaned ?? false,
  }
}

export function mapFinding(r: any): Finding {
  const sources = Array.isArray(r.Sources)
    ? r.Sources.filter((source: unknown): source is string => typeof source === 'string')
    : []
  const source = r.SourceLocation

  return {
    id: r.ID,
    engagementId: r.EngagementID ?? '',
    title: r.Title ?? '',
    description: r.Description ?? '',
    severity: r.Severity ?? 'unknown',
    cvssVector: r.CVSSVector ?? '',
    cwe: r.CWE ?? '',
    status: r.Status ?? 'open',
    dedupKey: r.DedupKey ?? '',
    kev: r.KEV ?? false,
    riskScore: r.RiskScore ?? 0,
    class: r.Class ?? 'third_party',
    scope: r.Scope ?? 'unknown',
    reachability: r.Reachability ?? 'unknown',
    impact: r.Impact ?? '',
    priority: r.Priority ?? 3,
    assignee: r.Assignee ?? '',
    assigneeUserId: r.assignee_user_id ?? undefined,
    version: r.Version ?? 1,
    kind: r.Kind ?? '',
    evidenceScore: r.EvidenceScore ?? 0,
    proposedBy: r.ProposedBy ?? '',
    complianceControls: (r.compliance_controls ?? []).map((c: any) => ({
      framework: c.Framework ?? '',
      id: c.ID ?? '',
      title: c.Title ?? '',
    })),
    directBumps: r.DirectBumps ?? [],
    publicExploit: r.PublicExploit ?? false,
    epssPercentile: r.EPSSPercentile ?? 0,
    sources,
    confidence: r.Confidence ?? '',
    advisoryId: r.AdvisoryID ?? '',
    occurrenceId: r.OccurrenceID ?? '',
    fixedVersion: r.FixedVersion ?? '',
    detectionState: r.DetectionState ?? '',
    evaluatedAt: r.EvaluatedAt ?? null,
    sourceLocation: typeof source?.file === 'string' && source.file !== '' && Number.isSafeInteger(source.start_line) && source.start_line > 0
      ? { file: source.file, startLine: source.start_line, origin: typeof source.origin === 'string' ? source.origin : undefined }
      : undefined,
  }
}

function mapSLAView(r: any): SLAView {
  const assessment = r?.assessment ?? {}
  const result = assessment.result ?? {}
  const inputs = assessment.inputs ?? {}
  const breakdown = result.breakdown ?? {}
  const lifecycle = r?.lifecycle ?? {}
  return {
    assessment: {
      tenantId: assessment.tenant_id ?? '',
      id: assessment.id ?? '',
      engagementId: assessment.engagement_id ?? '',
      findingId: assessment.finding_id ?? '',
      sourceRiskAssessmentId: assessment.source_risk_assessment_id ?? '',
      inputs: {
        severity: inputs.severity ?? 'unknown',
        cvssScore: inputs.cvss_score ?? 0,
        kev: inputs.kev ?? false,
        epss: inputs.epss ?? 0,
        publicPoC: inputs.public_poc ?? false,
        activeExploitation: inputs.active_exploitation ?? false,
        criticality: inputs.criticality ?? '',
        exposure: inputs.exposure ?? '',
        feasibility: inputs.feasibility ?? '',
      },
      result: {
        tier: result.tier ?? 'low',
        score: result.score ?? 0,
        breakdown: {
          severity: breakdown.severity ?? 0,
          exploitability: breakdown.exploitability ?? 0,
          threatIntel: breakdown.threat_intel ?? 0,
          exposure: breakdown.exposure ?? 0,
          criticality: breakdown.criticality ?? 0,
          feasibility: breakdown.feasibility ?? 0,
          overrides: breakdown.overrides ?? [],
        },
        mitigateBy: result.mitigate_by ?? '',
        remediateBy: result.remediate_by ?? '',
        reason: result.reason ?? '',
        computedAt: result.computed_at ?? '',
        configVersion: result.config_version ?? '',
      },
      inputHash: assessment.input_hash ?? '',
      configHash: assessment.config_hash ?? '',
      previousAssessmentId: assessment.previous_assessment_id ?? '',
      deadlineAnchorAt: assessment.deadline_anchor_at ?? '',
      assessedAt: assessment.assessed_at ?? '',
      createdAt: assessment.created_at ?? '',
    },
    lifecycle: {
      tenantId: lifecycle.tenant_id ?? '',
      engagementId: lifecycle.engagement_id ?? '',
      findingId: lifecycle.finding_id ?? '',
      assessmentId: lifecycle.assessment_id ?? '',
      status: lifecycle.status ?? 'open',
      version: lifecycle.version ?? 1,
      reason: lifecycle.reason ?? '',
      compensatingControl: lifecycle.compensating_control ?? '',
      acceptedBy: lifecycle.accepted_by ?? '',
      acceptedAt: lifecycle.accepted_at ?? null,
      acceptanceExpiresAt: lifecycle.acceptance_expires_at ?? null,
      updatedBy: lifecycle.updated_by ?? '',
      updatedAt: lifecycle.updated_at ?? '',
    },
    effectiveState: r?.effective_state ?? lifecycle.status ?? 'open',
    overdue: r?.overdue ?? false,
    acceptanceExpired: r?.acceptance_expired ?? false,
  }
}

export { mapSLAView }

function mapSLAAssessment(r: any): SLAAssessment {
  return mapSLAView({ assessment: r, lifecycle: {
    tenant_id: r?.tenant_id,
    engagement_id: r?.engagement_id,
    finding_id: r?.finding_id,
    assessment_id: r?.id,
    status: 'open',
    version: 1,
    updated_by: 'history',
    updated_at: r?.assessed_at,
  } }).assessment
}

function mapSLAEvent(r: any): SLAEvent {
  return {
    tenantId: r?.tenant_id ?? '',
    id: r?.id ?? '',
    engagementId: r?.engagement_id ?? '',
    findingId: r?.finding_id ?? '',
    assessmentId: r?.assessment_id ?? '',
    from: r?.from ?? 'open',
    to: r?.to ?? 'open',
    reason: r?.reason ?? '',
    compensatingControl: r?.compensating_control ?? '',
    acceptanceExpiresAt: r?.acceptance_expires_at ?? null,
    actor: r?.actor ?? '',
    beforeVersion: r?.before_version ?? 0,
    afterVersion: r?.after_version ?? 0,
    at: r?.at ?? '',
  }
}

function mapComment(r: any): FindingComment {
  const mentionUserIds = Array.isArray(r.mention_user_ids)
    ? r.mention_user_ids.filter((id: unknown): id is string => typeof id === 'string')
    : Array.isArray(r.MentionUserIDs)
      ? r.MentionUserIDs.filter((id: unknown): id is string => typeof id === 'string')
      : undefined
  return {
    id: r.ID ?? '',
    findingId: r.FindingID ?? '',
    author: r.Author ?? '',
    body: r.Body ?? '',
    ...(mentionUserIds ? { mentionUserIds } : {}),
    createdAt: r.CreatedAt ?? null,
  }
}

export const findingsApi = {
  // Third-party findings a pipeline imported through POST /engagements/{id}/sarif.
  listImportedFindings: async (engagementId: string): Promise<ImportedFinding[]> => {
    const res = await req(`/engagements/${encodeURIComponent(engagementId)}/imported-findings`)
    return Array.isArray(res) ? res.map(mapImportedFinding) : []
  },

  // #1184: record that a person decided an imported observation and a canonical finding describe one
  // issue. Omitting expectedVersion adopts; supplying it replaces the version in force, and a value that
  // is not the one in force is refused rather than applied.
  bindObservation: async (
    engagementId: string,
    observationId: string,
    body: { findingId: string; reason: string; expectedVersion?: number },
  ): Promise<ObservationBinding> =>
    mapObservationBinding(
      await req(
        `/engagements/${encodeURIComponent(engagementId)}/imported-findings/${encodeURIComponent(observationId)}/binding`,
        {
          method: 'POST',
          body: JSON.stringify({
            finding_id: body.findingId,
            reason: body.reason,
            ...(body.expectedVersion ? { expected_version: body.expectedVersion } : {}),
          }),
        },
      ),
    ),

  // Every version, newest decision first. Superseded versions are kept so a decision that turned out to
  // be wrong can be read against the one it replaced.
  observationBindings: async (engagementId: string): Promise<ObservationBinding[]> => {
    const res = await req(`/engagements/${encodeURIComponent(engagementId)}/observation-bindings`)
    return Array.isArray(res) ? res.map(mapObservationBinding) : []
  },

  findings: async (engagementId: string): Promise<Finding[]> =>
    ((await req(`/engagements/${encodeURIComponent(engagementId)}/findings`)) ?? []).map(mapFinding),

  updateFindingStatus: async (
    engagementId: string,
    findingId: string,
    status: string,
    version: number,
    note?: string,
  ): Promise<Finding> =>
    mapFinding(
      await req(`/engagements/${encodeURIComponent(engagementId)}/findings/${encodeURIComponent(findingId)}`, {
        method: 'PATCH',
        body: JSON.stringify({ status, note, version }),
      }),
    ),

  verifyFinding: async (
    engagementId: string,
    findingId: string,
    score: number,
    rationale: string,
    version: number,
  ): Promise<Finding> =>
    mapFinding(
      await req(`/engagements/${encodeURIComponent(engagementId)}/findings/${encodeURIComponent(findingId)}/verify`, {
        method: 'POST',
        body: JSON.stringify({ score, rationale, version }),
      }),
    ),

  createFinding: async (
    engagementId: string,
    input: { title: string; description: string; severity: string; cvssVector: string; cwe: string },
  ): Promise<Finding> =>
    mapFinding(
      await req(`/engagements/${encodeURIComponent(engagementId)}/findings`, {
        method: 'POST',
        body: JSON.stringify({
          title: input.title,
          description: input.description,
          severity: input.severity,
          cvss_vector: input.cvssVector,
          cwe: input.cwe,
        }),
      }),
    ),

  setFindingAssignee: async (
    engagementId: string,
    findingId: string,
    assignee: string,
    version: number,
  ): Promise<Finding> =>
    mapFinding(
      await req(`/engagements/${encodeURIComponent(engagementId)}/findings/${encodeURIComponent(findingId)}/assignee`, {
        method: 'PUT',
        body: JSON.stringify({ assignee, version }),
      }),
    ),

  findingComments: async (engagementId: string, findingId: string): Promise<FindingComment[]> =>
    (
      (await req(
        `/engagements/${encodeURIComponent(engagementId)}/findings/${encodeURIComponent(findingId)}/comments`,
      )) ?? []
    ).map(mapComment),

  addFindingComment: async (engagementId: string, findingId: string, body: string, mentionUserIds: string[] = []): Promise<FindingComment> =>
    mapComment(
      await req(`/engagements/${encodeURIComponent(engagementId)}/findings/${encodeURIComponent(findingId)}/comments`, {
        method: 'POST',
        body: JSON.stringify({ body, mention_user_ids: mentionUserIds }),
      }),
    ),

  cvssScore: async (vector: string): Promise<{ score: number; severity: string }> => {
    const r = await req(`/cvss?vector=${encodeURIComponent(vector)}`)
    return { score: r.score ?? 0, severity: r.severity ?? 'unknown' }
  },

  slas: async (engagementId: string): Promise<SLAView[]> => {
    const response = await req(`/engagements/${encodeURIComponent(engagementId)}/slas`)
    return (response?.slas ?? []).map(mapSLAView)
  },

  findingSLA: async (engagementId: string, findingId: string): Promise<SLAView> =>
    mapSLAView(await req(`/engagements/${encodeURIComponent(engagementId)}/slas/${encodeURIComponent(findingId)}`)),

  transitionSLA: async (engagementId: string, findingId: string, input: SLATransitionInput): Promise<SLAView> =>
    mapSLAView(await req(`/engagements/${encodeURIComponent(engagementId)}/slas/${encodeURIComponent(findingId)}/transition`, {
      method: 'POST',
      body: JSON.stringify({
        to: input.to,
        reason: input.reason,
        compensating_control: input.compensatingControl ?? '',
        acceptance_expires_at: input.acceptanceExpiresAt || null,
        version: input.version,
      }),
    })),

  slaAssessments: async (engagementId: string, findingId: string, signal?: AbortSignal): Promise<SLAAssessment[]> => {
    const response = await req(`/engagements/${encodeURIComponent(engagementId)}/slas/${encodeURIComponent(findingId)}/assessments`, signal ? { signal } : undefined)
    return (response?.assessments ?? []).map(mapSLAAssessment)
  },

  slaEvents: async (engagementId: string, findingId: string, signal?: AbortSignal): Promise<SLAEvent[]> => {
    const response = await req(`/engagements/${encodeURIComponent(engagementId)}/slas/${encodeURIComponent(findingId)}/events`, signal ? { signal } : undefined)
    return (response?.events ?? []).map(mapSLAEvent)
  },

  findingRetests: async (engagementId: string, findingId: string): Promise<Retest[]> =>
    (await req(`/engagements/${encodeURIComponent(engagementId)}/findings/${encodeURIComponent(findingId)}/retests`)) ?? [],

  recordRetest: async (
    engagementId: string,
    findingId: string,
    outcome: RetestOutcome,
    note: string,
    version: number,
  ): Promise<{ retest: Retest; finding: Finding }> => {
    const r = await req(`/engagements/${encodeURIComponent(engagementId)}/findings/${encodeURIComponent(findingId)}/retests`, {
      method: 'POST',
      body: JSON.stringify({ outcome, note, version }),
    })
    return { retest: r.retest as Retest, finding: mapFinding(r.finding) }
  },

  assigneeReview: async (
    cursor?: { engagement_id: string; finding_id: string },
    signal?: AbortSignal,
  ): Promise<{ items: Array<{ engagement_id: string; finding_id: string; legacy_assignee: string; reason: string }>; next?: { engagement_id: string; finding_id: string } | null }> => {
    const params = new URLSearchParams({ limit: '50' })
    if (cursor) {
      params.set('cursor_engagement_id', cursor.engagement_id)
      params.set('cursor_finding_id', cursor.finding_id)
    }
    return req(`/findings/assignee-review?${params}`, signal ? { signal } : undefined)
  },
}
