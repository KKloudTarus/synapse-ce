import { demoDependencies } from '../playground/dependency-data'
import { demoReport } from '../playground/demo-report'
import { http, HttpResponse } from 'msw'

import { matchGenerated } from './generated'
import { ticketingHandlers } from './ticketing'

// ============================================================================
// TIMESTAMPS
// ============================================================================
const NOW = new Date().toISOString()
const SLA_DAY_NS = 86400000000000
const SLA_POLICY = {
  tenant_id: 'tenant-dev',
  sha256: 'a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00',
  created_by: 'admin@dev',
  created_at: NOW,
  config: {
    version: 'sla-v1',
    weights: { severity: 35, exploitability: 25, threat_intel: 10, exposure: 15, criticality: 15, feasibility_relief: 15 },
    thresholds: { emergency: 85, critical: 70, high: 50, medium: 30 },
    due_ranges: {
      emergency: { mitigate_within: 1 * SLA_DAY_NS, remediate_within: 7 * SLA_DAY_NS },
      critical: { mitigate_within: 3 * SLA_DAY_NS, remediate_within: 15 * SLA_DAY_NS },
      high: { mitigate_within: 7 * SLA_DAY_NS, remediate_within: 30 * SLA_DAY_NS },
      medium: { mitigate_within: 30 * SLA_DAY_NS, remediate_within: 90 * SLA_DAY_NS },
      low: { mitigate_within: 90 * SLA_DAY_NS, remediate_within: 180 * SLA_DAY_NS },
      exception: { mitigate_within: 30 * SLA_DAY_NS, remediate_within: 180 * SLA_DAY_NS },
    },
  },
}
const HOUR_AGO = new Date(Date.now() - 3600_000).toISOString()
const DAY_AGO = new Date(Date.now() - 86400_000).toISOString()
const WEEK_AGO = new Date(Date.now() - 7 * 86400_000).toISOString()
const MONTH_AGO = new Date(Date.now() - 30 * 86400_000).toISOString()

const SCAN_RUNS = [
  {
    id: 'run-2026-02',
    engagement_id: 'eng-001',
    created_at: WEEK_AGO,
    manifest: {
      tool_versions: { 'synapse-sbom': '1.18.1', 'synapse-match': '0.86.1', synapse: 'dev' },
      vuln_db_snapshot: 'osv.dev@2026-02-20T00:00:00Z',
      advisory_db_version: 'v5@2026-02-20',
      correlation_version: 7,
      sbom_sha256: 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2',
      repro_score: 82,
      pinned_inputs: ['synapse-sbom', 'synapse-match', 'advisory-db'],
      unpinned_inputs: ['osv.dev'],
    },
    finding_keys: [
      'pkg:npm/lodash@4.17.20|CVE-2021-23337',
      'pkg:golang/github.com/gogo/protobuf@1.3.1|CVE-2021-3121',
      'pkg:pypi/pyyaml@5.3.1|CVE-2020-14343',
    ],
  },
  {
    id: 'run-2026-01',
    engagement_id: 'eng-001',
    created_at: MONTH_AGO,
    manifest: {
      tool_versions: { 'synapse-sbom': '1.17.0', 'synapse-match': '0.85.0', synapse: 'dev' },
      vuln_db_snapshot: 'osv.dev@2026-01-20T00:00:00Z',
      advisory_db_version: 'v5@2026-01-20',
      correlation_version: 7,
      sbom_sha256: '00998877665544332211aabbccddeeff00112233445566778899aabbccddeeff',
      repro_score: 82,
      pinned_inputs: ['synapse-sbom', 'synapse-match', 'advisory-db'],
      unpinned_inputs: ['osv.dev'],
    },
    finding_keys: [
      'pkg:golang/github.com/gogo/protobuf@1.3.1|CVE-2021-3121',
      'pkg:pypi/pyyaml@5.3.1|CVE-2020-14343',
    ],
  },
]

// Purple-coverage records carry no JSON tags server-side, so the mock uses PascalCase keys.
const PURPLE_COVERAGE = [
  { RunID: 'emu-feb', AssetID: 'asset-1', TechniqueID: 'T1059.001', TaxonomyRef: 'attack:T1059.001', Expected: 'det-powershell', Actual: ['det-powershell'], Verdict: 'covered', ComputedAt: WEEK_AGO },
  { RunID: 'emu-feb', AssetID: 'asset-1', TechniqueID: 'T1053.005', TaxonomyRef: 'attack:T1053.005', Expected: 'det-schtask', Actual: [], Verdict: 'gap', ComputedAt: WEEK_AGO },
  { RunID: 'emu-feb', AssetID: 'asset-1', TechniqueID: 'T1021.001', TaxonomyRef: 'attack:T1021.001', Expected: 'det-rdp', Actual: [], Verdict: 'unknown', ComputedAt: WEEK_AGO },
  { RunID: 'emu-feb', AssetID: 'asset-1', TechniqueID: 'T1552.001', TaxonomyRef: 'attack:T1552.001', Expected: '', Actual: [], Verdict: 'out_of_reach', ComputedAt: WEEK_AGO },
  { RunID: 'emu-jan', AssetID: 'asset-1', TechniqueID: 'T1059.001', TaxonomyRef: 'attack:T1059.001', Expected: 'det-powershell', Actual: [], Verdict: 'gap', ComputedAt: MONTH_AGO },
  { RunID: 'emu-jan', AssetID: 'asset-1', TechniqueID: 'T1053.005', TaxonomyRef: 'attack:T1053.005', Expected: 'det-schtask', Actual: [], Verdict: 'gap', ComputedAt: MONTH_AGO },
]

const PURPLE_WORK_ITEMS = [
  { TechniqueID: 'T1053.005', TaxonomyRef: 'attack:T1053.005', MissingDetection: 'det-schtask' },
]

const RECONCILE_RUN = {
  tenant_id: 't-1',
  id: 'rec-001',
  scope: 'tenant',
  advisory_id: '',
  dry_run: false,
  durable_job_id: 'job-rec-001',
  counts: { processed: 1284, added: 12, updated: 37, unchanged: 1201, superseded: 0, unmatchable: 28, retired: 6 },
  error_samples: [],
  state: 'succeeded',
  snapshot_at: HOUR_AGO,
  started_at: HOUR_AGO,
  finished_at: NOW,
  created_at: HOUR_AGO,
  updated_at: NOW,
}

const RECONCILE_DIFFS = [
  { run_id: 'rec-001', engagement_id: 'eng-001', advisory_id: 'CVE-2021-23337', component_fingerprint: 'pkg:npm/lodash@4.17.20', class: 'missing_occurrence', details: {}, created_at: NOW },
  { run_id: 'rec-001', engagement_id: 'eng-001', advisory_id: 'CVE-2020-14343', component_fingerprint: 'pkg:pypi/pyyaml@5.3.1', class: 'changed_occurrence', details: {}, created_at: NOW },
  { run_id: 'rec-001', engagement_id: 'eng-002', advisory_id: 'CVE-2021-3121', component_fingerprint: 'pkg:golang/github.com/gogo/protobuf@1.3.1', class: 'stale_occurrence', details: {}, created_at: NOW },
]

const ENG_VULN_OCCURRENCES = [
  { id: 'occ-1', engagement_id: 'eng-001', advisory_id: 'CVE-2021-23337', package_name: 'lodash', component_version: '4.17.20', ecosystem: 'npm', state: 'open', reachability: 'reachable', fixed_version: '4.17.21' },
  { id: 'occ-2', engagement_id: 'eng-001', advisory_id: 'CVE-2020-14343', package_name: 'pyyaml', component_version: '5.3.1', ecosystem: 'pypi', state: 'open', reachability: 'unknown', fixed_version: '5.4' },
]

const ENG_VULN_ACTIONS = [
  { id: 'act-1', engagement_id: 'eng-001', occurrence_id: 'occ-1', finding_id: 'f-1', type: 'remediate', status: 'open', title: 'Upgrade lodash to 4.17.21', reason_codes: ['reachable', 'has_fix'], created_at: DAY_AGO, updated_at: DAY_AGO },
  { id: 'act-2', engagement_id: 'eng-001', occurrence_id: 'occ-2', finding_id: 'f-2', type: 'triage', status: 'acknowledged', title: 'Assess pyyaml unsafe load exposure', reason_codes: ['no_reachability'], created_at: WEEK_AGO, updated_at: DAY_AGO },
]

const RISK_STORIES = [
  {
    asset_id: 'asset-web-01',
    identity: { kind: 'host', key: 'web-01', name: 'web-01.prod' },
    exposure: [{ description: 'internet-facing via edge LB', confidence: 'observed', qualifiers: ['public'] }],
    findings: [
      { finding_id: 'f-1', title: 'lodash prototype pollution (CVE-2021-23337)', severity: 'high', priority: 1, risk_score: 8.4, kev: false, reachability: 'reachable', reachable: true, on_attack_path: true, seen_under_attack: false, corroboration: ['reachable', 'on_attack_path'], rank_reason: 'raised by corroboration: reachable + on_attack_path', last_observed: WEEK_AGO, stale: false },
      { finding_id: 'f-2', title: 'pyyaml unsafe load (CVE-2020-14343)', severity: 'medium', priority: 3, risk_score: 5.1, kev: false, reachability: 'unknown', reachable: false, on_attack_path: false, seen_under_attack: false, corroboration: [], rank_reason: 'base priority; no corroborating signals', last_observed: MONTH_AGO, stale: true },
    ],
    paths: [{ summary: 'edge LB -> web-01 -> db-01', confidence: 'inferred', qualifiers: [] }],
    detections: [{ rule_id: 'proc.suspicious_shell', severity: 'high', observed: DAY_AGO, stale: false, qualifiers: [] }],
    score: 1,
    qualifiers: ['internet_facing', 'under_active_attack_path'],
    generated_at: NOW,
  },
  {
    asset_id: 'asset-db-01',
    identity: { kind: 'host', key: 'db-01', name: 'db-01.prod' },
    exposure: [],
    findings: [],
    paths: [],
    detections: [],
    score: 0,
    qualifiers: [],
    generated_at: NOW,
  },
]

// ============================================================================
// MOCK DATA
// ============================================================================

// --- Capabilities ---
// Wire shape: `capabilityView` in internal/adapter/httpapi/capability_handler.go, resolved from
// internal/usecase/capabilities/service.go.
const WIRED = {
  state: 'available', source: 'this_process', reason: 'Wired in this API process at startup.',
  observed_at: NOW, observed_age_seconds: 0,
}
const UNOBSERVED_WORKER = {
  state: 'unknown', source: 'none', reason: 'Work runs on synapse-worker; this server records no worker readiness.',
}
const UNOBSERVED_MODEL = {
  state: 'unknown', source: 'none', reason: 'Calls the configured model provider; this server records no provider readiness.',
}
const CAPABILITIES = [
  { key: 'fleet', name: 'Agent fleet transport', enabled: true, switch: 'SYNAPSE_FLEET_ENABLED', readiness: WIRED },
  { key: 'fleet_assets', name: 'Fleet asset model', enabled: true, switch: 'SYNAPSE_FLEET_ASSETS_ENABLED', readiness: WIRED },
  { key: 'fleet_host_ingest', name: 'Fleet host ingest', enabled: true, switch: 'SYNAPSE_FLEET_HOST_INGEST_ENABLED', readiness: WIRED },
  { key: 'fleet_detection_ingest', name: 'Fleet detection ingest', enabled: true, switch: 'SYNAPSE_FLEET_DETECTION_INGEST_ENABLED', readiness: WIRED },
  { key: 'fleet_telemetry_ingest', name: 'Fleet telemetry ingest', enabled: true, switch: 'SYNAPSE_FLEET_TELEMETRY_INGEST_ENABLED', readiness: WIRED },
  { key: 'fleet_cluster_ingest', name: 'Fleet cluster ingest', enabled: true, switch: 'SYNAPSE_FLEET_CLUSTER_INGEST_ENABLED', readiness: WIRED },
  { key: 'agent', name: 'AI agent orchestration', enabled: true, switch: 'SYNAPSE_AGENT_ENABLED', readiness: UNOBSERVED_MODEL },
  { key: 'ai_triage', name: 'AI false-positive triage', enabled: true, switch: 'SYNAPSE_FP_TRIAGE_ENABLED', readiness: UNOBSERVED_MODEL },
  { key: 'judgments', name: 'Judgment lifecycle', enabled: true, switch: 'SYNAPSE_JUDGMENTS_ENABLED', readiness: WIRED },
  { key: 'sla', name: 'SLA governance', enabled: true, switch: 'SYNAPSE_SLA_ENABLED', readiness: WIRED },
  { key: 'cspm', name: 'Cloud posture', enabled: true, switch: 'SYNAPSE_CSPM_ENABLED', readiness: UNOBSERVED_WORKER },
  { key: 'dast', name: 'Dynamic testing', enabled: true, switch: 'SYNAPSE_DAST_ENABLED', readiness: UNOBSERVED_WORKER },
  {
    key: 'taint', name: 'Taint analysis', enabled: true, switch: 'SYNAPSE_TAINT_ENABLED',
    readiness: { state: 'unknown', source: 'none', reason: 'Runs a sandboxed helper during scans; this server records no helper readiness.' },
  },
  { key: 'js_reachability', name: 'JavaScript reachability', enabled: true, switch: 'SYNAPSE_JS_REACHABILITY_ENABLED', readiness: WIRED },
  { key: 'sandbox', name: 'Sandboxed execution', enabled: true, switch: 'SYNAPSE_SANDBOX_ENABLED', readiness: UNOBSERVED_WORKER },
  { key: 'ownership', name: 'Ownership routing', enabled: true, switch: 'SYNAPSE_OWNERSHIP_MODE', readiness: WIRED },
  { key: 'notifications', name: 'Tenant notifications', enabled: true, switch: 'SYNAPSE_NOTIFICATIONS_ENABLED', readiness: UNOBSERVED_WORKER },
  { key: 'ticketing', name: 'Ticketing', enabled: true, switch: 'SYNAPSE_TICKETING_ENABLED', readiness: UNOBSERVED_WORKER },
  { key: 'inbound_webhooks', name: 'Inbound SCM webhooks', enabled: true, switch: 'SYNAPSE_INBOUND_WEBHOOKS_ENABLED', readiness: WIRED },
  { key: 'writeup_drafts', name: 'Write-up drafts', enabled: true, switch: 'SYNAPSE_WRITEUP_DRAFTS_ENABLED', readiness: WIRED },
  { key: 'docpublish', name: 'Documentation publishing', enabled: true, switch: '', readiness: UNOBSERVED_WORKER },
  {
    key: 'oidc', name: 'OIDC sign-in', enabled: false, switch: 'SYNAPSE_OIDC_ENABLED',
    readiness: { state: 'unavailable', source: 'configuration', reason: 'Switched off by configuration.' },
  },
]

// --- Engagements ---
// Wire shape: `engagementView` in internal/adapter/httpapi/resource_view.go. Exported so
// src/lib/api.contract.test.ts can assert these fixtures still carry the keys the server sends;
// a mock that drifts back to Go field names is what let the PascalCase mappers survive.
export const ENGAGEMENTS = [
  { id: 'eng-001', tenant_id: 'tenant-dev', project_id: '', business_asset_id: 'ba-001', name: 'synapse-ce-audit', client: 'Internal', status: 'active', findings_count: { total: 45, critical: 4, high: 12, medium: 19, low: 10, info: 0 }, last_scan_date: HOUR_AGO, last_scan_status: 'succeeded', scope: { in_scope: [{ kind: 'repo', value: 'https://github.com/KKloudTarus/synapse-ce.git' }], out_of_scope: [] }, roe: { allowed_tool_classes: [], blackouts: [] }, authorized_from: MONTH_AGO, authorized_to: null, timezone: 'UTC', live_recon_enabled: false, created_at: MONTH_AGO, updated_at: MONTH_AGO },
  { id: 'eng-002', tenant_id: 'tenant-dev', project_id: '', business_asset_id: '', name: 'gin-framework-scan', client: 'OSS Review', status: 'completed', findings_count: { total: 3, critical: 0, high: 1, medium: 2, low: 0, info: 0 }, last_scan_date: WEEK_AGO, last_scan_status: 'succeeded', scope: { in_scope: [{ kind: 'repo', value: 'https://github.com/gin-gonic/gin.git' }], out_of_scope: [] }, roe: { allowed_tool_classes: [], blackouts: [] }, authorized_from: WEEK_AGO, authorized_to: null, timezone: 'UTC', live_recon_enabled: false, created_at: WEEK_AGO, updated_at: WEEK_AGO },
  { id: 'eng-003', tenant_id: 'tenant-dev', project_id: '', business_asset_id: 'ba-002', name: 'api-pentest-q3', client: 'Acme Corp', status: 'active', findings_count: { total: 8, critical: 0, high: 2, medium: 4, low: 2, info: 0 }, last_scan_date: DAY_AGO, last_scan_status: 'failed', scope: { in_scope: [{ kind: 'domain', value: 'api.acme.io' }, { kind: 'url', value: 'https://api.acme.io/v2' }], out_of_scope: [{ kind: 'host', value: '10.0.0.0/8' }] }, roe: { allowed_tool_classes: ['scanner', 'fuzzer'], blackouts: [] }, authorized_from: WEEK_AGO, authorized_to: new Date(Date.now() + 30 * 86400_000).toISOString(), timezone: 'UTC', live_recon_enabled: true, offensive_roe: { customer_contact: 'Alex Rivera <alex@acme.io>', emergency_contact: '+1-555-0142 (SOC)', risk_ceiling: 'high', exclusions_checked: true }, created_at: WEEK_AGO, updated_at: WEEK_AGO },
  { id: 'eng-004', tenant_id: 'tenant-dev', project_id: '', business_asset_id: 'ba-004', name: 'payment-gateway-review', client: 'Payments', status: 'active', findings_count: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 }, last_scan_date: HOUR_AGO, last_scan_status: 'running', last_scan_stage: 'scanning vulnerabilities', scope: { in_scope: [{ kind: 'repo', value: 'https://github.com/internal/payment-service.git' }], out_of_scope: [] }, roe: { allowed_tool_classes: [], blackouts: [] }, authorized_from: DAY_AGO, authorized_to: null, timezone: 'UTC', live_recon_enabled: false, created_at: DAY_AGO, updated_at: DAY_AGO },
  { id: 'eng-005', tenant_id: 'tenant-dev', project_id: '', business_asset_id: 'ba-005', name: 'auth-hardening', client: '', status: 'draft', scope: { in_scope: [{ kind: 'repo', value: 'https://github.com/internal/auth-service.git' }], out_of_scope: [] }, roe: { allowed_tool_classes: [], blackouts: [] }, authorized_from: null, authorized_to: null, timezone: 'UTC', live_recon_enabled: false, created_at: DAY_AGO, updated_at: DAY_AGO },
  { id: 'eng-006', tenant_id: 'tenant-dev', project_id: '', business_asset_id: '', name: 'mobile-app-scan', client: '', status: 'draft', scope: { in_scope: [{ kind: 'repo', value: 'https://github.com/internal/mobile-app.git' }], out_of_scope: [] }, roe: { allowed_tool_classes: [], blackouts: [] }, authorized_from: null, authorized_to: null, timezone: 'UTC', live_recon_enabled: false, created_at: NOW, updated_at: NOW },
]

// --- Fleet incidents -- PascalCase matching the Go API output (mapIncident) ---
const FLEET_INCIDENTS = [
  { ID: 'inc-001', AssetID: 'asset-web01', Title: 'DNS beaconing from web01 (det.suspicious_dns_beacon)', Severity: 'high', State: 'open', Disposition: 'unknown', OwnerID: '', DetectionIDs: ['det-1', 'det-2'], Risk: { Risk: 72, Confidence: 80, Coverage: 65 }, MergedInto: '', Comments: [], Responses: [], Revision: 2, CreatedAt: HOUR_AGO, UpdatedAt: HOUR_AGO },
  { ID: 'inc-002', AssetID: 'asset-db01', Title: 'Credential file read by unexpected process on db01', Severity: 'critical', State: 'investigating', Disposition: 'true_positive', OwnerID: 'analyst-1', DetectionIDs: ['det-3'], Risk: { Risk: 88, Confidence: 90, Coverage: 70 }, MergedInto: '', Comments: [], Responses: [], Revision: 5, CreatedAt: DAY_AGO, UpdatedAt: HOUR_AGO },
  { ID: 'inc-003', AssetID: 'asset-web01', Title: 'Burst of failed SSH logins', Severity: 'medium', State: 'resolved', Disposition: 'benign', OwnerID: 'analyst-2', DetectionIDs: ['det-4'], Risk: { Risk: 20, Confidence: 60, Coverage: 80 }, MergedInto: '', Comments: [], Responses: [], Revision: 3, CreatedAt: WEEK_AGO, UpdatedAt: DAY_AGO },
]

// --- Findings (for engagement detail) -- PascalCase matching Go API output ---
// A coherent catalogue: every record's title, description, severity, CWE, CVSS, kind, package and
// reachability describe the same vulnerability. The generator this replaced cycled each field on a
// different modulus, so a cross-site scripting finding could be typed "license" and a package could
// carry another package's PURL. A security demo that contradicts itself teaches the wrong thing.
type FindingSeed = {
  title: string
  description: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  cwe: number
  cvss: string
  kind: 'vulnerability' | 'license' | 'code_quality'
  pkg: string
  version: string
  advisory: string
  reachability: 'reachable' | 'unreachable' | 'unknown'
  cls: 'third_party' | 'first_party' | 'configuration'
  kev?: boolean
}

const FINDING_SEEDS: FindingSeed[] = [
  { title: 'Prototype pollution in lodash merge', description: 'lodash.merge walks attacker-controlled keys, so a crafted payload can reach Object.prototype and change application behaviour globally.', severity: 'critical', cwe: 1321, cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', kind: 'vulnerability', pkg: 'lodash', version: '4.17.20', advisory: 'CVE-2021-23337', reachability: 'reachable', cls: 'third_party', kev: true },
  { title: 'SQL injection in user lookup', description: 'The user id is concatenated into the query in handlers/user.go:42 instead of being bound as a parameter.', severity: 'critical', cwe: 89, cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', kind: 'vulnerability', pkg: '', version: '', advisory: '', reachability: 'reachable', cls: 'first_party' },
  { title: 'Remote code execution in express body parser', description: 'A malformed multipart body reaches an unbounded parser path and can execute attacker-controlled input.', severity: 'critical', cwe: 94, cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', kind: 'vulnerability', pkg: 'express', version: '4.17.1', advisory: 'CVE-2024-29041', reachability: 'reachable', cls: 'third_party', kev: true },
  { title: 'Hardcoded AWS secret key', description: 'A long-lived AWS secret is committed in config/dev.go:12 and is present in every build artefact.', severity: 'critical', cwe: 798, cvss: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N', kind: 'vulnerability', pkg: '', version: '', advisory: '', reachability: 'reachable', cls: 'first_party' },
  { title: 'Server-side request forgery in webhook relay', description: 'The relay follows a user-supplied URL without an allowlist, so an internal metadata endpoint is reachable from the public API.', severity: 'critical', cwe: 918, cvss: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N', kind: 'vulnerability', pkg: '', version: '', advisory: '', reachability: 'reachable', cls: 'first_party' },

  { title: 'Cross-site scripting (reflected)', description: 'User input is echoed into the HTML response in handlers/auth.go without contextual encoding.', severity: 'high', cwe: 79, cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', kind: 'vulnerability', pkg: '', version: '', advisory: '', reachability: 'reachable', cls: 'first_party' },
  { title: 'Path traversal in file upload', description: 'The destination path is built from the uploaded filename in middleware/static.go:88 with no normalisation.', severity: 'high', cwe: 22, cvss: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N', kind: 'vulnerability', pkg: '', version: '', advisory: '', reachability: 'reachable', cls: 'first_party' },
  { title: 'Regular expression denial of service in axios', description: 'A redirect header is matched by a backtracking expression, so a crafted response stalls the event loop.', severity: 'high', cwe: 1333, cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', kind: 'vulnerability', pkg: 'axios', version: '0.21.1', advisory: 'CVE-2021-3749', reachability: 'reachable', cls: 'third_party' },
  { title: 'Signature bypass in jsonwebtoken', description: 'A token with alg "none" is accepted when the verifier does not pin the algorithm, so any session can be forged.', severity: 'high', cwe: 347, cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N', kind: 'vulnerability', pkg: 'jsonwebtoken', version: '8.5.1', advisory: 'CVE-2022-23540', reachability: 'unknown', cls: 'third_party' },
  { title: 'Insecure deserialization of session payload', description: 'Untrusted session data is deserialized before the signature is checked.', severity: 'high', cwe: 502, cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', kind: 'vulnerability', pkg: '', version: '', advisory: '', reachability: 'unknown', cls: 'first_party' },
  { title: 'Open redirect in login return path', description: 'The post-login redirect target is not validated against an allowlist.', severity: 'high', cwe: 601, cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N', kind: 'vulnerability', pkg: '', version: '', advisory: '', reachability: 'reachable', cls: 'first_party' },
  { title: 'GPL-3.0 dependency in a distributed binary', description: 'chart.js is GPL-3.0-only in this revision, which conflicts with the product license for a shipped artefact.', severity: 'high', cwe: 0, cvss: '', kind: 'license', pkg: 'chart.js', version: '3.9.1', advisory: '', reachability: 'reachable', cls: 'third_party' },

  { title: 'Missing rate limit on the authentication endpoint', description: 'The sign-in route has no per-identity limit, so credential stuffing is bounded only by network speed.', severity: 'medium', cwe: 770, cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', kind: 'vulnerability', pkg: '', version: '', advisory: '', reachability: 'reachable', cls: 'configuration' },
  { title: 'TLS 1.0 still enabled on the public listener', description: 'The listener negotiates TLS 1.0, which has no modern cipher suite worth keeping.', severity: 'medium', cwe: 326, cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N', kind: 'vulnerability', pkg: '', version: '', advisory: '', reachability: 'reachable', cls: 'configuration' },
  { title: 'Information disclosure through error responses', description: 'An unhandled error returns the stack trace to the caller, naming internal paths and package versions.', severity: 'medium', cwe: 209, cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', kind: 'vulnerability', pkg: '', version: '', advisory: '', reachability: 'reachable', cls: 'first_party' },
  { title: 'Denial of service in the helmet CSP builder', description: 'A long directive list is rebuilt per request, so a crafted configuration multiplies request cost.', severity: 'medium', cwe: 400, cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', kind: 'vulnerability', pkg: 'helmet', version: '4.6.0', advisory: 'CVE-2022-24999', reachability: 'unreachable', cls: 'third_party' },
  { title: 'Permissive CORS allows credentialed cross-origin reads', description: 'The cors middleware reflects the request origin while allowing credentials.', severity: 'medium', cwe: 942, cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N', kind: 'vulnerability', pkg: 'cors', version: '2.8.5', advisory: '', reachability: 'reachable', cls: 'configuration' },
  { title: 'Session cookie missing SameSite', description: 'The session cookie is set without SameSite, so it rides cross-site requests.', severity: 'medium', cwe: 1275, cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N', kind: 'vulnerability', pkg: '', version: '', advisory: '', reachability: 'reachable', cls: 'configuration' },
  { title: 'Unpinned base image in the production Dockerfile', description: 'The build pulls a floating tag, so two builds of the same commit can ship different system packages.', severity: 'medium', cwe: 1104, cvss: '', kind: 'code_quality', pkg: '', version: '', advisory: '', reachability: 'unknown', cls: 'configuration' },
  { title: 'Duplicated validation logic across three handlers', description: 'The same input validation is reimplemented in three places and they have already drifted apart.', severity: 'medium', cwe: 1041, cvss: '', kind: 'code_quality', pkg: '', version: '', advisory: '', reachability: 'unknown', cls: 'first_party' },
  { title: 'AGPL-3.0 transitive dependency', description: 'A transitive dependency is AGPL-3.0, which the policy allows only for internal services.', severity: 'medium', cwe: 0, cvss: '', kind: 'license', pkg: 'date-fns', version: '2.29.3', advisory: '', reachability: 'unknown', cls: 'third_party' },

  { title: 'Verbose request logging includes bearer tokens', description: 'The access log records the Authorization header at debug level.', severity: 'low', cwe: 532, cvss: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N', kind: 'vulnerability', pkg: '', version: '', advisory: '', reachability: 'unreachable', cls: 'configuration' },
  { title: 'Outdated typescript with no known advisory', description: 'The pinned compiler is four minor versions behind; no advisory applies, but the gap blocks newer fixes.', severity: 'low', cwe: 1104, cvss: '', kind: 'code_quality', pkg: 'typescript', version: '5.0.2', advisory: '', reachability: 'unknown', cls: 'third_party' },
  { title: 'Missing integrity attribute on an external script', description: 'A third-party script is loaded without subresource integrity.', severity: 'low', cwe: 353, cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N', kind: 'vulnerability', pkg: '', version: '', advisory: '', reachability: 'reachable', cls: 'configuration' },
  { title: 'Unused export increases the reachable surface', description: 'A debug helper is exported from the package entry point and reachable from consumers.', severity: 'low', cwe: 1061, cvss: '', kind: 'code_quality', pkg: '', version: '', advisory: '', reachability: 'reachable', cls: 'first_party' },
  { title: 'ISC and MIT dual license needs a recorded choice', description: 'The package offers two licenses and the policy requires the chosen one to be recorded.', severity: 'low', cwe: 0, cvss: '', kind: 'license', pkg: 'morgan', version: '1.10.0', advisory: '', reachability: 'unknown', cls: 'third_party' },

  { title: 'Dependency graph depth exceeds the review threshold', description: 'The longest transitive path is eleven levels deep, which the policy flags for review rather than failure.', severity: 'info', cwe: 0, cvss: '', kind: 'code_quality', pkg: '', version: '', advisory: '', reachability: 'unknown', cls: 'third_party' },
  { title: 'SBOM recorded without a build identifier', description: 'The SBOM carries no build id, so it cannot be tied back to a pipeline run.', severity: 'info', cwe: 0, cvss: '', kind: 'code_quality', pkg: '', version: '', advisory: '', reachability: 'unknown', cls: 'configuration' },
]

const SEVERITY_RISK = { critical: 95, high: 74, medium: 52, low: 28, info: 8 } as const
const SEVERITY_PRIORITY = { critical: 1, high: 2, medium: 3, low: 4, info: 5 } as const

// 45 findings from 27 seeds: the tail repeats earlier seeds against later advisory ids, which is what
// a real engagement looks like when one package contributes several records.
const FINDINGS = Array.from({ length: 45 }, (_, i) => {
  const seed = FINDING_SEEDS[i % FINDING_SEEDS.length]
  const repeat = Math.floor(i / FINDING_SEEDS.length)
  const advisory = seed.advisory && repeat > 0 ? `${seed.advisory}-${repeat}` : seed.advisory
  const status = seed.severity === 'critical' ? 'open' : i % 7 === 3 ? 'triaged' : i % 11 === 5 ? 'resolved' : i % 13 === 9 ? 'false_positive' : 'open'
  return {
    ID: `finding-${String(i + 1).padStart(3, '0')}`,
    EngagementID: 'eng-001',
    Title: seed.title,
    Description: seed.description,
    Severity: seed.severity,
    CVSSVector: seed.cvss,
    CWE: seed.cwe ? `CWE-${seed.cwe}` : '',
    Status: status,
    DedupKey: seed.pkg ? `sca:vuln:${seed.pkg}:${advisory || seed.version}` : `sast:${seed.cwe}:finding-${i + 1}`,
    KEV: seed.kev === true,
    RiskScore: SEVERITY_RISK[seed.severity] - repeat,
    Class: seed.cls,
    Scope: 'production',
    Reachability: seed.reachability,
    Impact: '',
    Priority: SEVERITY_PRIORITY[seed.severity],
    Assignee: i % 5 === 0 ? 'alice' : i % 5 === 1 ? 'bob' : '',
    Version: 1,
    Kind: seed.kind,
    EvidenceScore: seed.reachability === 'reachable' ? 92 - repeat * 3 : seed.reachability === 'unknown' ? 61 : 38,
    ProposedBy: '',
    compliance_controls: seed.cwe === 89 || seed.cwe === 79 ? [{ Framework: 'OWASP', ID: 'A03:2021', Title: 'Injection' }] : [],
  }
})

// The engagement's counts are derived rather than written down, so the list and the overview cannot
// disagree. They did: the record claimed 4 critical and 12 high where the findings held 5 and 10.
const FINDING_COUNTS = FINDINGS.reduce(
  (acc, f) => ({ ...acc, total: acc.total + 1, [f.Severity]: (acc[f.Severity as keyof typeof acc] as number) + 1 }),
  { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
)

// Assigned rather than written into the literal above: ENGAGEMENTS is declared first, and the
// overview and the list disagreed when the record carried its own hand-written totals.
ENGAGEMENTS[0].findings_count = FINDING_COUNTS


// --- Scan Result (PascalCase for components, snake_case for other fields) ---
const SCAN_RESULT = {
  target: 'https://github.com/KKloudTarus/synapse-ce.git',
  scan_mode: 'full',
  languages: [
    { Name: 'Go', Percent: 58 },
    { Name: 'TypeScript', Percent: 24 },
    { Name: 'JavaScript', Percent: 12 },
    { Name: 'Shell', Percent: 4 },
    { Name: 'Dockerfile', Percent: 2 },
  ],
  sbom: {
    Components: Array.from({ length: 52 }, (_, i) => {
      // One source for the identity: PURL and on-disk location derive from the name, so a component
      // called dotenv no longer carries the PURL of axios.
      const [name, version, license, firstParty] = ([
        ['express', '4.17.1', 'MIT', false], ['lodash', '4.17.20', 'MIT', false], ['axios', '0.21.1', 'MIT', false],
        ['jsonwebtoken', '8.5.1', 'MIT', false], ['helmet', '4.6.0', 'MIT', false], ['cors', '2.8.5', 'MIT', false],
        ['morgan', '1.10.0', 'MIT', false], ['dotenv', '16.3.1', 'BSD-2-Clause', false], ['pg', '8.11.3', 'MIT', false],
        ['redis', '4.6.7', 'MIT', false], ['typescript', '5.0.2', 'Apache-2.0', false], ['vite', '8.3.0', 'MIT', false],
        ['react', '19.0.0', 'MIT', false], ['react-dom', '19.0.0', 'MIT', false], ['tailwindcss', '4.3.3', 'MIT', false],
        ['vitest', '5.0.1', 'MIT', false], ['msw', '2.15.0', 'MIT', false], ['zod', '3.22.4', 'MIT', false],
        ['date-fns', '2.29.3', 'AGPL-3.0-only', false], ['chart.js', '3.9.1', 'GPL-3.0-only', false],
        ['@synapse/report-templates', '1.4.2', 'MIT', true], ['@synapse/engine-core', '1.4.2', 'MIT', true],
      ] as const)[i % 22]
      const spdx: Record<string, string> = { MIT: 'MIT License', 'Apache-2.0': 'Apache License 2.0', 'BSD-2-Clause': 'BSD 2-Clause', 'AGPL-3.0-only': 'GNU AGPL v3', 'GPL-3.0-only': 'GNU GPL v3' }
      const copyleft = license.startsWith('GPL') || license.startsWith('AGPL')
      return {
        Name: name,
        Version: version,
        PURL: `pkg:npm/${name}@${version}`,
        Licenses: [{ SPDXID: license, Name: spdx[license], Category: copyleft ? 'copyleft' : 'permissive' }],
        LicenseSource: i % 3 === 2 ? 'concluded' : 'declared',
        LicenseConfidence: 'high',
        UnknownReason: '',
        FirstParty: firstParty,
        Location: `node_modules/${name}/package.json`,
      }
    }),
    // Edges reference PURLs that exist in Components above; the previous version invented a new
    // version number per edge, so the graph pointed at packages the SBOM never listed.
    Dependencies: Array.from({ length: 40 }, (_, i) => {
      const edges = [
        ['pkg:npm/express@4.17.1', 'pkg:npm/cors@2.8.5'],
        ['pkg:npm/express@4.17.1', 'pkg:npm/helmet@4.6.0'],
        ['pkg:npm/express@4.17.1', 'pkg:npm/morgan@1.10.0'],
        ['pkg:npm/axios@0.21.1', 'pkg:npm/lodash@4.17.20'],
        ['pkg:npm/jsonwebtoken@8.5.1', 'pkg:npm/lodash@4.17.20'],
        ['pkg:npm/@synapse/engine-core@1.4.2', 'pkg:npm/zod@3.22.4'],
        ['pkg:npm/@synapse/report-templates@1.4.2', 'pkg:npm/date-fns@2.29.3'],
        ['pkg:npm/vite@8.3.0', 'pkg:npm/typescript@5.0.2'],
      ] as const
      const [ref, dep] = edges[i % edges.length]
      return { Ref: ref, DependsOn: [dep] }
    }),
  },
  vulnerabilities: Array.from({ length: 18 }, (_, i) => ({
    ID: `CVE-2026-${1000 + i}`,
    Source: ['osv', 'nvd', 'ghsa'][i % 3],
    Severity: (['critical', 'high', 'high', 'medium', 'medium', 'low'] )[i % 6],
    CVSSVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    CVSSScore: [9.8, 8.1, 7.5, 6.3, 5.4, 3.2][i % 6],
    Component: ['express', 'lodash', 'axios', 'jsonwebtoken', 'helmet', 'cors'][i % 6],
    Version: ['4.18.2', '4.17.21', '1.6.7', '9.0.0', '7.1.0', '2.8.5'][i % 6],
    FixedVersion: i % 3 === 0 ? `${Math.floor(i / 3) + 5}.0.0` : '',
    Description: ['Prototype pollution in object merge', 'ReDoS in email validator regex', 'SSRF via redirect following', 'XSS in template literal injection', 'Authentication bypass via JWT none algo', 'Memory leak in connection pool'][i % 6],
    KEV: i % 6 === 0,
    EPSS: [0.92, 0.67, 0.45, 0.23, 0.12, 0.05][i % 6],
    Path: i % 3 === 0 ? ['express', 'body-parser', 'qs'] : [],
    Direct: i % 2 === 0,
    Sources: [['osv', 'nvd'], ['nvd'], ['ghsa', 'osv']][i % 3],
    Confidence: ['high', 'high', 'medium', 'medium', 'low', 'high'][i % 6],
    Detections: [{ Source: 'osv', AdvisoryID: `GHSA-${String.fromCharCode(97 + i)}bcd-${1234 + i}`, Severity: (['critical', 'high', 'high', 'medium', 'medium', 'low'] )[i % 6], FixedVersion: i % 3 === 0 ? `${Math.floor(i / 3) + 5}.0.0` : '' }],
    FirstParty: false,
    Unversioned: false,
  })),
  licenses: [
    { license: 'MIT', category: 'permissive', verdict: 'allow', components: Array.from({ length: 28 }, (_, i) => `comp-${i}`) },
    { license: 'Apache-2.0', category: 'permissive', verdict: 'allow', components: Array.from({ length: 15 }, (_, i) => `comp-${i + 28}`) },
    { license: 'GPL-3.0-only', category: 'copyleft', verdict: 'deny', components: ['comp-4', 'comp-9', 'comp-14'] },
    { license: 'BSD-3-Clause', category: 'permissive', verdict: 'allow', components: ['comp-2', 'comp-7', 'comp-12', 'comp-17', 'comp-22', 'comp-27'] },
    { license: 'ISC', category: 'permissive', verdict: 'allow', components: ['comp-3', 'comp-8', 'comp-13'] },
    { license: 'UNKNOWN', category: 'unknown', verdict: 'warn', components: ['comp-50', 'comp-51'] },
  ],
  findings: FINDINGS.slice(0, 35),
  slas: [],
  ai_triage: [
    { finding_id: 'finding-001', dedup_key: 'sca:vuln:express:CVE-2026-1000', verdict: 'refuted', driver: 'input_sanitized', confidence: 87, suspected_fp: true, proposer_model: 'google/gemma-4-26b-a4b-it:free', proposer_provider: 'openrouter', proposer_model_family: 'google', verifier_model: 'nvidia/nemotron-3.5-lightning:free', verifier_provider: 'openrouter', verifier_model_family: 'nvidia', independence_policy: 'model_family', prompt_version: 'v3.2', policy_version: '2026.08', policy_reason: 'both_models_agree_refuted', shadow: false, would_gate_exempt: true, gate_exempt: false, review_required: true, verified: true, verifier_verdict: 'refuted', verifier_driver: 'input_sanitized', verifier_confidence: 82 },
    { finding_id: 'finding-005', dedup_key: 'sca:vuln:helmet:CVE-2026-1004', verdict: 'sound', driver: '', confidence: 92, suspected_fp: false, proposer_model: 'google/gemma-4-26b-a4b-it:free', proposer_provider: 'openrouter', proposer_model_family: 'google', verifier_model: 'nvidia/nemotron-3.5-lightning:free', verifier_provider: 'openrouter', verifier_model_family: 'nvidia', independence_policy: 'model_family', prompt_version: 'v3.2', policy_version: '2026.08', policy_reason: 'both_models_agree_sound', shadow: false, would_gate_exempt: false, gate_exempt: false, review_required: false, verified: true, verifier_verdict: 'sound', verifier_driver: '', verifier_confidence: 90 },
  ],
  tool_versions: { 'synapse-sbom': '1.18.1', 'synapse-match': '0.87.0', 'synapse-callgraph': '0.4.2' },
  vuln_db_snapshot: '2026-08-22T00:00:00Z',
  completeness: { lockfiles: ['package-lock.json', 'go.sum'], components_total: 52, components_resolved: 52, confident: true, warning: '' },
  license_coverage: { total: 52, detected: 50, unknown: 2, pct: 96.2 },
  finding_quality: { raw_findings: 45, actionable: 28, background: 5, production: 35, development: 10, example_test: 3, third_party: 30, first_party_historical: 2, version_coverage_pct: 94, path_coverage_pct: 88, confidence: 'high', by_priority: { '1': 5, '2': 12, '3': 18, '4': 7, '5': 3 } },
  manifest: { tool_versions: { 'synapse-sbom': '1.18.1', 'synapse-match': '0.87.0' }, vuln_db_snapshot: '2026-08-22T00:00:00Z', advisory_db_version: '5', correlation_version: 2, sbom_sha256: 'abc123def456', repro_score: 100, pinned_inputs: ['synapse-sbom@1.18.1', 'synapse-match@0.87.0'], unpinned_inputs: [] },
  code_quality: {
    inventory: { languages: [{ language: 'Go', files: 245, code_lines: 38200, comment_lines: 4800, blank_lines: 6100, functions: 1420, functions_known: true }, { language: 'TypeScript', files: 156, code_lines: 22400, comment_lines: 1200, blank_lines: 3400, functions: 890, functions_known: true }] },
    findings: FINDINGS.slice(30, 45),
    duplication: { blocks: [{ tokens: 120, occurrences: [{ file: 'src/handlers/user.go', start_line: 45, end_line: 58 }, { file: 'src/handlers/admin.go', start_line: 22, end_line: 35 }] }], duplicated_lines: 340, total_lines: 60600, files: 8 },
    rating: { security: 'B', reliability: 'A', maintainability: 'B', tech_debt_minutes: 2840, debt_ratio_pct: 3.2, lines_of_code: 60600 },
  },
  debug_events: [
    { stage: 'acquire', step: 'git_clone', status: 'done', message: 'Cloned synapse-ce.git', tool: 'git', counts: {}, started_at: new Date(Date.now() - 300000).toISOString(), finished_at: new Date(Date.now() - 280000).toISOString(), duration_ms: 20000, error: '' },
    { stage: 'sbom', step: 'sbom_build', status: 'done', message: '52 components identified', tool: 'synapse-sbom', counts: { components: 52 }, started_at: new Date(Date.now() - 280000).toISOString(), finished_at: new Date(Date.now() - 250000).toISOString(), duration_ms: 30000, error: '' },
    { stage: 'vuln', step: 'advisory_match', status: 'done', message: '18 vulnerabilities matched', tool: 'synapse-match', counts: { vulnerabilities: 18 }, started_at: new Date(Date.now() - 250000).toISOString(), finished_at: new Date(Date.now() - 220000).toISOString(), duration_ms: 30000, error: '' },
    { stage: 'license', step: 'classify', status: 'done', message: '50/52 licenses resolved', tool: 'synapse', counts: { resolved: 50, unknown: 2 }, started_at: new Date(Date.now() - 220000).toISOString(), finished_at: new Date(Date.now() - 200000).toISOString(), duration_ms: 20000, error: '' },
    { stage: 'quality', step: 'sast_scan', status: 'done', message: '15 code quality findings', tool: 'synapse-ast', counts: { findings: 15 }, started_at: new Date(Date.now() - 200000).toISOString(), finished_at: new Date(Date.now() - 150000).toISOString(), duration_ms: 50000, error: '' },
    { stage: 'correlate', step: 'dedup', status: 'done', message: 'Deduplicated findings', tool: 'synapse', counts: { raw: 63, deduped: 45 }, started_at: new Date(Date.now() - 150000).toISOString(), finished_at: new Date(Date.now() - 140000).toISOString(), duration_ms: 10000, error: '' },
  ],
}

// --- Business Assets ---
// Technical assets and host rows. The ids are the ones /assets/edges references, so the asset graph
// draws nodes for its edges instead of an empty canvas.
const TECHNICAL_ASSETS = [
  { ID: 'ta-host-web01', Kind: 'host', Key: 'host:web01.prod', Name: 'web01.prod', Attributes: { environment: 'production', region: 'us-east-1', os: 'ubuntu 24.04' } },
  { ID: 'ta-host-db01', Kind: 'host', Key: 'host:db01.prod', Name: 'db01.prod', Attributes: { environment: 'production', region: 'us-east-1', os: 'ubuntu 24.04' } },
  { ID: 'ta-wl-checkout', Kind: 'workload', Key: 'k8s:prod/checkout', Name: 'checkout', Attributes: { namespace: 'prod', replicas: '3', cluster: 'prod-use1' } },
  { ID: 'ta-wl-orders', Kind: 'workload', Key: 'k8s:prod/orders', Name: 'orders', Attributes: { namespace: 'prod', replicas: '2', cluster: 'prod-use1' } },
  { ID: 'ta-img-checkout', Kind: 'image', Key: 'oci:ghcr.io/acme/checkout@sha256:4f1a', Name: 'checkout:1.8.2', Attributes: { registry: 'ghcr.io', digest: 'sha256:4f1a9c2e' } },
  { ID: 'ta-img-orders', Kind: 'image', Key: 'oci:ghcr.io/acme/orders@sha256:7b3d', Name: 'orders:2.1.0', Attributes: { registry: 'ghcr.io', digest: 'sha256:7b3d5e81' } },
  { ID: 'ta-exposure-lb', Kind: 'exposure', Key: 'net:checkout.acme.example:443', Name: 'checkout.acme.example', Attributes: { port: '443', scheme: 'https', reachable: 'internet' } },
  { ID: 'ta-repo-synapse', Kind: 'repository', Key: 'git:github.com/KKloudTarus/synapse-ce', Name: 'synapse-ce', Attributes: { default_branch: 'main', visibility: 'private' } },
]

type HostSummaryFixture = { total: number; critical: number; high: number; medium: number; low: number; info: number; fixable: number; kev: number }

const hostRow = (
  asset: (typeof TECHNICAL_ASSETS)[number],
  engagement: string,
  packages: number,
  summary: HostSummaryFixture,
  scanStatus: string,
) => ({
  asset,
  engagement_id: engagement,
  packages,
  recorded_at: HOUR_AGO,
  last_scan: { job_id: `scan-${asset.ID}`, status: scanStatus, stage: 'done', error: '', started_at: HOUR_AGO, finished_at: NOW },
  summary,
})

const FLEET_HOST_ROWS = [
  hostRow(TECHNICAL_ASSETS[0], 'eng-001', 412, { total: 31, critical: 2, high: 7, medium: 14, low: 6, info: 2, fixable: 22, kev: 1 }, 'succeeded'),
  hostRow(TECHNICAL_ASSETS[1], 'eng-001', 388, { total: 18, critical: 1, high: 3, medium: 9, low: 4, info: 1, fixable: 12, kev: 0 }, 'succeeded'),
  hostRow(TECHNICAL_ASSETS[2], 'eng-002', 204, { total: 9, critical: 0, high: 2, medium: 5, low: 2, info: 0, fixable: 7, kev: 0 }, 'succeeded'),
]

const BUSINESS_ASSETS = [
  { ID: 'ba-001', Key: 'synapse-platform', Name: 'Synapse Security Platform', Description: 'Core SCA/SAST platform', Lifecycle: 'active', Criticality: 'high', Owner: 'security-engineering', Type: 'application', Metadata: {}, Version: 1, Audit: { CreatedAt: MONTH_AGO, UpdatedAt: NOW }, posture: 'critical', posture_explanation: '' },
  { ID: 'ba-002', Key: 'acme-api', Name: 'Acme Public API', Description: 'Customer-facing REST API', Lifecycle: 'active', Criticality: 'high', Owner: 'platform-team', Type: 'application', Metadata: {}, Version: 1, Audit: { CreatedAt: MONTH_AGO, UpdatedAt: WEEK_AGO }, posture: 'high_risk', posture_explanation: '' },
  { ID: 'ba-003', Key: 'internal-tools', Name: 'Internal Tooling', Description: 'Developer productivity tools', Lifecycle: 'active', Criticality: 'medium', Owner: 'devops', Type: 'system', Metadata: {}, Version: 1, Audit: { CreatedAt: MONTH_AGO, UpdatedAt: DAY_AGO }, posture: 'attention', posture_explanation: '' },
  { ID: 'ba-004', Key: 'payment-service', Name: 'Payment Gateway', Description: 'Stripe integration microservice', Lifecycle: 'active', Criticality: 'critical', Owner: 'payments-team', Type: 'business_service', Metadata: {}, Version: 1, Audit: { CreatedAt: MONTH_AGO, UpdatedAt: DAY_AGO }, posture: 'high_risk', posture_explanation: '' },
  { ID: 'ba-005', Key: 'auth-service', Name: 'Auth & Identity Service', Description: 'OAuth2/OIDC provider', Lifecycle: 'active', Criticality: 'critical', Owner: 'security-engineering', Type: 'application', Metadata: {}, Version: 1, Audit: { CreatedAt: MONTH_AGO, UpdatedAt: WEEK_AGO }, posture: 'attention', posture_explanation: '' },
  { ID: 'ba-006', Key: 'data-pipeline', Name: 'Data Pipeline', Description: 'ETL and analytics pipeline', Lifecycle: 'active', Criticality: 'medium', Owner: 'data-team', Type: 'system', Metadata: {}, Version: 1, Audit: { CreatedAt: MONTH_AGO, UpdatedAt: DAY_AGO }, posture: 'good', posture_explanation: '' },
  { ID: 'ba-007', Key: 'mobile-app', Name: 'Mobile App (iOS/Android)', Description: 'Customer mobile application', Lifecycle: 'active', Criticality: 'high', Owner: 'mobile-team', Type: 'product', Metadata: {}, Version: 1, Audit: { CreatedAt: MONTH_AGO, UpdatedAt: WEEK_AGO }, posture: 'unknown', posture_explanation: '' },
  { ID: 'ba-008', Key: 'cdn-edge', Name: 'CDN Edge Layer', Description: 'CloudFront + Lambda@Edge', Lifecycle: 'active', Criticality: 'medium', Owner: 'platform-team', Type: 'system', Metadata: {}, Version: 1, Audit: { CreatedAt: MONTH_AGO, UpdatedAt: NOW }, posture: 'good', posture_explanation: '' },
]

// --- AI Triage Reviews (Review Queue) ---
const REVIEWS = [
  { id: 'rev-001', tenant_id: 't1', engagement_id: 'eng-001', project_id: 'proj-001', finding_id: 'finding-001', dedup_key: 'cq:sast:sql-injection:handlers/user.go:42', title: 'Potential SQL injection in user query handler', severity: 'high', cwe: 'CWE-89', owner: '', state: 'pending', verdict: 'refuted', driver: 'input_sanitized', confidence: 87, suspected_fp: true, proposer_model: 'google/gemma-4-26b-a4b-it:free', proposer_provider: 'openrouter', proposer_model_family: 'google', verifier_model: 'nvidia/nemotron-3.5-lightning:free', verifier_provider: 'openrouter', verifier_model_family: 'nvidia', independence_policy: 'model_family', prompt_version: 'v3.2', verified: true, verifier_verdict: 'refuted', verifier_driver: 'input_sanitized', verifier_confidence: 82, policy_version: '2026.08', policy_reason: 'both_models_agree_refuted', shadow: false, would_gate_exempt: true, gate_exempt: false, review_required: true, evidence_ref: 'ev-001', decided_by: '', decision_rationale: '', created_at: HOUR_AGO, updated_at: HOUR_AGO, decided_at: null, version: 1 },
  { id: 'rev-002', tenant_id: 't1', engagement_id: 'eng-001', project_id: 'proj-001', finding_id: 'finding-005', dedup_key: 'cq:sast:path-traversal:middleware/static.go:88', title: 'Path traversal in static file middleware', severity: 'critical', cwe: 'CWE-22', owner: '', state: 'pending', verdict: 'refuted', driver: 'constant_or_literal', confidence: 91, suspected_fp: true, proposer_model: 'google/gemma-4-26b-a4b-it:free', proposer_provider: 'openrouter', proposer_model_family: 'google', verifier_model: 'nvidia/nemotron-3.5-lightning:free', verifier_provider: 'openrouter', verifier_model_family: 'nvidia', independence_policy: 'model_family', prompt_version: 'v3.2', verified: true, verifier_verdict: 'refuted', verifier_driver: 'constant_or_literal', verifier_confidence: 89, policy_version: '2026.08', policy_reason: 'both_models_agree_refuted', shadow: false, would_gate_exempt: true, gate_exempt: false, review_required: true, evidence_ref: 'ev-002', decided_by: '', decision_rationale: '', created_at: HOUR_AGO, updated_at: HOUR_AGO, decided_at: null, version: 1 },
  { id: 'rev-003', tenant_id: 't1', engagement_id: 'eng-001', project_id: 'proj-001', finding_id: 'finding-008', dedup_key: 'cq:sast:xss:render/template.go:155', title: 'Cross-site scripting in template rendering', severity: 'medium', cwe: 'CWE-79', owner: 'alice', state: 'accepted', verdict: 'refuted', driver: 'test_or_example_code', confidence: 95, suspected_fp: true, proposer_model: 'google/gemma-4-26b-a4b-it:free', proposer_provider: 'openrouter', proposer_model_family: 'google', verifier_model: 'nvidia/nemotron-3.5-lightning:free', verifier_provider: 'openrouter', verifier_model_family: 'nvidia', independence_policy: 'model_family', prompt_version: 'v3.2', verified: true, verifier_verdict: 'refuted', verifier_driver: 'test_or_example_code', verifier_confidence: 93, policy_version: '2026.08', policy_reason: 'test_fixture', shadow: false, would_gate_exempt: true, gate_exempt: true, review_required: true, evidence_ref: 'ev-003', decided_by: 'admin', decision_rationale: 'Confirmed: test fixture code', created_at: DAY_AGO, updated_at: HOUR_AGO, decided_at: HOUR_AGO, version: 2 },
  { id: 'rev-004', tenant_id: 't1', engagement_id: 'eng-003', project_id: 'proj-002', finding_id: 'finding-012', dedup_key: 'cq:sast:hardcoded-secret:config/dev.go:12', title: 'Hardcoded credential in development config', severity: 'high', cwe: 'CWE-798', owner: '', state: 'rejected', verdict: 'refuted', driver: 'constant_or_literal', confidence: 78, suspected_fp: true, proposer_model: 'google/gemma-4-26b-a4b-it:free', proposer_provider: 'openrouter', proposer_model_family: 'google', verifier_model: 'nvidia/nemotron-3.5-lightning:free', verifier_provider: 'openrouter', verifier_model_family: 'nvidia', independence_policy: 'model_family', prompt_version: 'v3.2', verified: true, verifier_verdict: 'sound', verifier_driver: '', verifier_confidence: 85, policy_version: '2026.08', policy_reason: 'verifier_disagrees', shadow: false, would_gate_exempt: false, gate_exempt: false, review_required: true, evidence_ref: 'ev-004', decided_by: 'admin', decision_rationale: 'Real credential, not a FP', created_at: DAY_AGO, updated_at: DAY_AGO, decided_at: DAY_AGO, version: 2 },
  { id: 'rev-005', tenant_id: 't1', engagement_id: 'eng-001', project_id: 'proj-001', finding_id: 'finding-015', dedup_key: 'cq:sast:open-redirect:handlers/auth.go:201', title: 'Open redirect in OAuth callback handler', severity: 'medium', cwe: 'CWE-601', owner: '', state: 'pending', verdict: 'refuted', driver: 'input_sanitized', confidence: 84, suspected_fp: true, proposer_model: 'google/gemma-4-26b-a4b-it:free', proposer_provider: 'openrouter', proposer_model_family: 'google', verifier_model: 'nvidia/nemotron-3.5-lightning:free', verifier_provider: 'openrouter', verifier_model_family: 'nvidia', independence_policy: 'model_family', prompt_version: 'v3.2', verified: true, verifier_verdict: 'refuted', verifier_driver: 'input_sanitized', verifier_confidence: 80, policy_version: '2026.08', policy_reason: 'both_models_agree_refuted', shadow: false, would_gate_exempt: true, gate_exempt: false, review_required: true, evidence_ref: 'ev-005', decided_by: '', decision_rationale: '', created_at: NOW, updated_at: NOW, decided_at: null, version: 1 },
]

// --- AI Triage Observability ---
const OBSERVABILITY = {
  generated_at: NOW,
  totals: { value: 'all', request_count: 347, average_latency_millis: 1834, timeout_count: 5, parse_failure_count: 3, provider_failure_count: 2, circuit_open_count: 0, total_tokens: 685920, estimated_cost_micro_usd: 0, comparisons: 174, disagreements: 12, gate_exemptions: 18, findings: 458 },
  by_model: [
    { value: 'google/gemma-4-26b-a4b-it:free', request_count: 185, average_latency_millis: 1650, timeout_count: 2, parse_failure_count: 1, provider_failure_count: 0, circuit_open_count: 0, total_tokens: 365000, estimated_cost_micro_usd: 0, comparisons: 0, disagreements: 0, gate_exemptions: 0, findings: 0 },
    { value: 'nvidia/nemotron-3.5-lightning:free', request_count: 162, average_latency_millis: 2045, timeout_count: 3, parse_failure_count: 2, provider_failure_count: 2, circuit_open_count: 0, total_tokens: 320920, estimated_cost_micro_usd: 0, comparisons: 0, disagreements: 0, gate_exemptions: 0, findings: 0 },
  ],
  by_prompt_version: [{ value: 'v3.2', request_count: 347, average_latency_millis: 1834, timeout_count: 5, parse_failure_count: 3, provider_failure_count: 2, circuit_open_count: 0, total_tokens: 685920, estimated_cost_micro_usd: 0, comparisons: 174, disagreements: 12, gate_exemptions: 18, findings: 458 }],
  by_cwe: [
    { value: 'CWE-89', request_count: 65, average_latency_millis: 1920, timeout_count: 1, parse_failure_count: 0, provider_failure_count: 0, circuit_open_count: 0, total_tokens: 129000, estimated_cost_micro_usd: 0, comparisons: 33, disagreements: 3, gate_exemptions: 5, findings: 65 },
    { value: 'CWE-79', request_count: 52, average_latency_millis: 1750, timeout_count: 1, parse_failure_count: 1, provider_failure_count: 0, circuit_open_count: 0, total_tokens: 98000, estimated_cost_micro_usd: 0, comparisons: 26, disagreements: 2, gate_exemptions: 4, findings: 52 },
    { value: 'CWE-22', request_count: 38, average_latency_millis: 1680, timeout_count: 0, parse_failure_count: 1, provider_failure_count: 0, circuit_open_count: 0, total_tokens: 74000, estimated_cost_micro_usd: 0, comparisons: 19, disagreements: 3, gate_exemptions: 3, findings: 38 },
    { value: 'CWE-798', request_count: 28, average_latency_millis: 1550, timeout_count: 0, parse_failure_count: 0, provider_failure_count: 1, circuit_open_count: 0, total_tokens: 52000, estimated_cost_micro_usd: 0, comparisons: 14, disagreements: 2, gate_exemptions: 2, findings: 28 },
    { value: 'CWE-918', request_count: 22, average_latency_millis: 2100, timeout_count: 1, parse_failure_count: 0, provider_failure_count: 0, circuit_open_count: 0, total_tokens: 44000, estimated_cost_micro_usd: 0, comparisons: 11, disagreements: 1, gate_exemptions: 1, findings: 22 },
  ],
  by_project: [
    { value: 'synapse-ce', request_count: 198, average_latency_millis: 1790, timeout_count: 3, parse_failure_count: 2, provider_failure_count: 1, circuit_open_count: 0, total_tokens: 392000, estimated_cost_micro_usd: 0, comparisons: 99, disagreements: 7, gate_exemptions: 11, findings: 258 },
    { value: 'gin-gonic/gin', request_count: 149, average_latency_millis: 1900, timeout_count: 2, parse_failure_count: 1, provider_failure_count: 1, circuit_open_count: 0, total_tokens: 293920, estimated_cost_micro_usd: 0, comparisons: 75, disagreements: 5, gate_exemptions: 7, findings: 200 },
  ],
  distribution: { schema_version: '1', sample_size: 458, language_basis_points: { go: 5800, javascript: 2400, typescript: 1200, python: 600 }, cwe_basis_points: { 'CWE-89': 1420, 'CWE-79': 1135, 'CWE-22': 830, 'CWE-798': 612, 'CWE-918': 480 }, project_basis_points: { 'synapse-ce': 5633, 'gin-gonic/gin': 4367 } },
  alerts: [{ project_id: 'proj-synapse', project_name: 'synapse-ce', alert: { metric: 'disagreement_rate', observed_basis_points: 707, baseline_basis_points: 400, deviation_basis_points: 307, sample_size: 99, message: 'Disagreement rate elevated above baseline for synapse-ce' } }],
}

// --- Remediation SLA ---
const SLA_ITEMS = [
  { assessment: { tenant_id: 't1', id: 'sla-001', engagement_id: 'eng-001', finding_id: 'finding-001', source_risk_assessment_id: 'ra-1', inputs: { severity: 'critical', cvss_score: 9.8, kev: true, epss: 0.92, public_poc: true, active_exploitation: true, criticality: 'high', exposure: 'external', feasibility: 'patch_available' }, result: { tier: 'emergency', score: 98, breakdown: { severity: 30, exploitability: 25, threat_intel: 20, exposure: 10, criticality: 8, feasibility: 5, overrides: ['kev_active'] }, mitigate_by: new Date(Date.now() + 86400_000).toISOString(), remediate_by: new Date(Date.now() + 3 * 86400_000).toISOString(), reason: 'Active exploitation + KEV + external', computed_at: HOUR_AGO, config_version: '2026.08' }, input_hash: 'abc', config_hash: 'cfg', previous_assessment_id: '', deadline_anchor_at: DAY_AGO, assessed_at: HOUR_AGO, created_at: DAY_AGO }, lifecycle: { tenant_id: 't1', engagement_id: 'eng-001', finding_id: 'finding-001', assessment_id: 'sla-001', status: 'open', version: 1, reason: '', compensating_control: '', accepted_by: '', accepted_at: null, acceptance_expires_at: null, updated_by: 'system', updated_at: HOUR_AGO }, effective_state: 'open', overdue: false, acceptance_expired: false },
  { assessment: { tenant_id: 't1', id: 'sla-002', engagement_id: 'eng-001', finding_id: 'finding-003', source_risk_assessment_id: 'ra-2', inputs: { severity: 'high', cvss_score: 7.5, kev: false, epss: 0.45, public_poc: true, active_exploitation: false, criticality: 'medium', exposure: 'external', feasibility: 'patch_available' }, result: { tier: 'critical', score: 72, breakdown: { severity: 25, exploitability: 18, threat_intel: 12, exposure: 8, criticality: 5, feasibility: 4, overrides: [] }, mitigate_by: new Date(Date.now() + 7 * 86400_000).toISOString(), remediate_by: new Date(Date.now() + 14 * 86400_000).toISOString(), reason: 'High + public PoC + external', computed_at: HOUR_AGO, config_version: '2026.08' }, input_hash: 'def', config_hash: 'cfg', previous_assessment_id: '', deadline_anchor_at: WEEK_AGO, assessed_at: HOUR_AGO, created_at: WEEK_AGO }, lifecycle: { tenant_id: 't1', engagement_id: 'eng-001', finding_id: 'finding-003', assessment_id: 'sla-002', status: 'mitigating', version: 2, reason: 'WAF rule deployed', compensating_control: 'WAF block rule #4521', accepted_by: '', accepted_at: null, acceptance_expires_at: null, updated_by: 'alice', updated_at: DAY_AGO }, effective_state: 'mitigating', overdue: false, acceptance_expired: false },
  { assessment: { tenant_id: 't1', id: 'sla-003', engagement_id: 'eng-001', finding_id: 'finding-005', source_risk_assessment_id: 'ra-3', inputs: { severity: 'critical', cvss_score: 9.1, kev: true, epss: 0.88, public_poc: true, active_exploitation: true, criticality: 'high', exposure: 'external', feasibility: 'no_patch' }, result: { tier: 'emergency', score: 95, breakdown: { severity: 28, exploitability: 24, threat_intel: 20, exposure: 10, criticality: 8, feasibility: 5, overrides: ['no_vendor_patch'] }, mitigate_by: new Date(Date.now() - 2 * 86400_000).toISOString(), remediate_by: new Date(Date.now() - 86400_000).toISOString(), reason: 'KEV + no vendor patch', computed_at: WEEK_AGO, config_version: '2026.08' }, input_hash: 'ghi', config_hash: 'cfg', previous_assessment_id: '', deadline_anchor_at: new Date(Date.now() - 10 * 86400_000).toISOString(), assessed_at: WEEK_AGO, created_at: new Date(Date.now() - 10 * 86400_000).toISOString() }, lifecycle: { tenant_id: 't1', engagement_id: 'eng-001', finding_id: 'finding-005', assessment_id: 'sla-003', status: 'accepted_risk', version: 3, reason: 'No patch available', compensating_control: 'Network segmentation + IDS', accepted_by: 'ciso', accepted_at: DAY_AGO, acceptance_expires_at: new Date(Date.now() + 30 * 86400_000).toISOString(), updated_by: 'ciso', updated_at: DAY_AGO }, effective_state: 'accepted_risk', overdue: true, acceptance_expired: false },
]

// --- Fleet ---
const PRIVACY_POLICY_V1 = {
  dispositions: { 'process.comm': 'allow', 'process.arg': 'redact', 'process.path': 'allow', 'process.env': 'drop', 'file.path': 'hash', 'file.comm': 'allow', 'network.comm': 'allow', 'privilege.comm': 'allow' },
  redact_secrets: true,
  max_arg_len: 4096,
  max_arg_count: 64,
  max_path_len: 1024,
  version: 'v1',
}
const PRIVACY_ACTIVE = { tenant_id: 't-1', policy: PRIVACY_POLICY_V1, digest: 'sha256:aa11bb22cc33dd44ee55', created_by: 'operator', created_at: WEEK_AGO }
const PRIVACY_HISTORY = [
  PRIVACY_ACTIVE,
  { tenant_id: 't-1', policy: { ...PRIVACY_POLICY_V1, dispositions: { ...PRIVACY_POLICY_V1.dispositions, 'process.arg': 'allow' } }, digest: 'sha256:ff99ee88dd77cc66', created_by: 'operator', created_at: MONTH_AGO },
]

const FLEET_AGENTS = [
  { id: 'agent-001', name: 'prod-scanner-01', platform: 'linux/amd64', agent_version: '0.9.4', state: 'healthy', last_seen: NOW, capabilities: ['scan.host', 'scan.container', 'detect.runtime'], current_work: 2 },
  { id: 'agent-002', name: 'staging-scanner', platform: 'linux/arm64', agent_version: '0.9.3', state: 'healthy', last_seen: HOUR_AGO, capabilities: ['scan.host', 'detect.runtime'], current_work: 0 },
  { id: 'agent-003', name: 'dev-workstation', platform: 'darwin/arm64', agent_version: '0.9.4', state: 'stale', last_seen: DAY_AGO, capabilities: ['scan.host'], current_work: 0 },
  { id: 'agent-004', name: 'ci-runner-pool-1', platform: 'linux/amd64', agent_version: '0.9.2', state: 'healthy', last_seen: NOW, capabilities: ['scan.host', 'scan.container', 'scan.iac'], current_work: 1 },
  { id: 'agent-005', name: 'k8s-node-scanner', platform: 'linux/amd64', agent_version: '0.9.4', state: 'healthy', last_seen: NOW, capabilities: ['scan.host', 'scan.container', 'detect.runtime', 'scan.k8s'], current_work: 3 },
]

const FLEET_COVERAGE = [
  { asset_id: 'ba-001', capability: 'scan.host', verdict: 'covered', detail: 'Last scan 2h ago', last_run: HOUR_AGO, agent_id: 'agent-001' },
  { asset_id: 'ba-001', capability: 'detect.runtime', verdict: 'covered', detail: 'Active monitoring', last_run: NOW, agent_id: 'agent-001' },
  { asset_id: 'ba-001', capability: 'scan.container', verdict: 'covered', detail: 'Last scan 1h ago', last_run: HOUR_AGO, agent_id: 'agent-001' },
  { asset_id: 'ba-002', capability: 'scan.host', verdict: 'stale', detail: 'Last scan 3 days ago', last_run: new Date(Date.now() - 3 * 86400_000).toISOString(), agent_id: 'agent-002' },
  { asset_id: 'ba-002', capability: 'detect.runtime', verdict: 'partial', detail: 'Agent outdated', last_run: DAY_AGO, agent_id: 'agent-002' },
  { asset_id: 'ba-003', capability: 'scan.host', verdict: 'agent_missing', detail: 'No agent assigned', last_run: '', agent_id: '' },
  { asset_id: 'ba-003', capability: 'scan.iac', verdict: 'covered', detail: 'CI pipeline scan', last_run: HOUR_AGO, agent_id: 'agent-004' },
]

// --- Dashboard ---
const DASHBOARD = {
  range_days: 30, generated_at: NOW,
  asset_posture: { critical: 2, high_risk: 5, attention: 8, unknown: 3, good: 14 },
  assets_by_criticality: { critical: 3, high: 5, medium: 7, low: 5 },
  active_findings_by_severity: { critical: 4, high: 22, medium: 58, low: 112, info: 89, unknown: 3 },
  findings_over_time: Array.from({ length: 30 }, (_, i) => ({ date: new Date(Date.now() - (29 - i) * 86400_000).toISOString().split('T')[0], counts: { critical: Math.max(0, 6 - Math.floor(i / 6)), high: 18 + Math.floor(Math.random() * 8), medium: 50 + Math.floor(Math.random() * 15), low: 100 + Math.floor(Math.random() * 20) } })),
  findings_without_timestamp: 8, external_findings_included: true,
}

// --- Code Quality Projects ---
// Wire shape: `projectView` in internal/adapter/httpapi/resource_view.go, plus the
// `latest_analysis`/`latest_job` enrichment `projectSummaryResponse` adds on the list route.
// Exported for the contract assertions in src/lib/api.contract.test.ts.
export const PROJECTS = [
  { id: 'proj-001', tenant_id: 'tenant-dev', name: 'Synapse CE', key: 'synapse-ce', source_binding: { kind: 'git', value: 'https://github.com/KKloudTarus/synapse-ce.git', ref: 'main' }, default_profile_by_lang: { go: 'default', typescript: 'default' }, gate_id: 'default', created_at: MONTH_AGO, updated_at: MONTH_AGO, latest_analysis: { id: 'an-001', gate: { passed: false, results: [{ metric: 'new_critical_issues', condition: '= 0', actual: 2, passed: false }] }, gate_info: { key: 'default', name: 'Synapse Way', source: 'managed' }, created_at: HOUR_AGO, source_commit: 'a1b2c3d', rating: { security: 'B', reliability: 'A', maintainability: 'C' }, issues: { total: 47, by_severity: { critical: 2, high: 8, medium: 19, low: 18 } }, quality_counts: { security: 9, reliability: 0, maintainability: 38 }, new_code: { counts: { total: 5, critical: 1, high: 2, medium: 2, low: 0 }, period: 'previous_version' } }, latest_job: { id: 'job-001', status: 'succeeded' } },
  { id: 'proj-002', tenant_id: 'tenant-dev', name: 'Gin Framework', key: 'gin-gonic', source_binding: { kind: 'git', value: 'https://github.com/gin-gonic/gin.git', ref: 'master' }, default_profile_by_lang: { go: 'default' }, gate_id: 'default', created_at: WEEK_AGO, updated_at: WEEK_AGO, latest_analysis: { id: 'an-002', gate: { passed: true, results: [{ metric: 'new_critical_issues', condition: '= 0', actual: 0, passed: true }] }, gate_info: { key: 'default', name: 'Synapse Way', source: 'managed' }, created_at: DAY_AGO, source_commit: 'f4e5d6c', rating: { security: 'A', reliability: 'A', maintainability: 'B' }, issues: { total: 12, by_severity: { critical: 0, high: 2, medium: 5, low: 5 } }, quality_counts: { security: 0, reliability: 0, maintainability: 12 }, new_code: { counts: { total: 1, critical: 0, high: 0, medium: 1, low: 0 }, period: 'previous_version' } }, latest_job: { id: 'job-002', status: 'succeeded' } },
]

// --- Rules ---
// Field names must track the API contract in internal/adapter/httpapi/rule_handler.go
// (`default_severity`, `qualities`) — otherwise the mock masks integration breaks.
const RULES = Array.from({ length: 25 }, (_, i) => ({
  key: `go:S${1000 + i}`, name: ['SQL injection', 'XSS prevention', 'Path traversal', 'CSRF protection', 'Auth bypass', 'Insecure random', 'Hardcoded secret', 'Weak hash', 'Open redirect', 'SSRF'][i % 10], language: i < 15 ? 'go' : 'typescript', type: ['vulnerability', 'bug', 'code_smell'][i % 3], default_severity: (['critical', 'high', 'medium', 'low'])[i % 4], qualities: [['security'], ['reliability'], ['maintainability'], ['security', 'reliability']][i % 4], tags: [['owasp-top10', 'injection'], ['owasp-top10', 'xss'], ['path-traversal'], ['csrf'], ['auth']][i % 5], cwe: [`CWE-${[89, 79, 22, 352, 287, 330, 798, 328, 601, 918][i % 10]}`],
}))

// --- Quality Gates ---
const QUALITY_GATES = [
  { key: 'default', name: 'Synapse Way', built_in: true, conditions: [{ metric: 'new_critical_issues', op: '=', value: '0' }, { metric: 'coverage', op: '>=', value: '80' }] },
  { key: 'relaxed', name: 'Relaxed', built_in: false, conditions: [{ metric: 'new_critical_issues', op: '=', value: '0' }] },
]

// --- Quality Profiles ---
const QUALITY_PROFILES = [
  { key: 'synapse-way-go', name: 'Synapse way (Go)', language: 'go', is_default: true, rule_count: 142, built_in: true },
  { key: 'recommended-go', name: 'Recommended (Go)', language: 'go', is_default: false, rule_count: 118, built_in: true },
  { key: 'strict-go', name: 'Strict (Go)', language: 'go', is_default: false, rule_count: 142, built_in: true },
  { key: 'synapse-way-typescript', name: 'Synapse way (TypeScript)', language: 'typescript', is_default: true, rule_count: 98, built_in: true },
  { key: 'recommended-typescript', name: 'Recommended (TypeScript)', language: 'typescript', is_default: false, rule_count: 80, built_in: true },
  { key: 'strict-typescript', name: 'Strict (TypeScript)', language: 'typescript', is_default: false, rule_count: 98, built_in: true },
]

// --- Vulnerability Intelligence ---
const VULN_INTEL_TITLES = ['Remote code execution in serializer', 'Authentication bypass via token reuse', 'Memory corruption in parser', 'Information disclosure in error handler', 'Denial of service via regex', 'SQL injection in ORM query builder', 'Prototype pollution in merge utility', 'SSRF via URL parsing bypass', 'Insecure deserialization in message handler', 'Open redirect in OAuth callback', 'XML external entity injection', 'Path traversal in file upload', 'Weak cryptographic hash function', 'Cleartext transmission of credentials', 'Improper certificate validation']
const VULN_INTEL = {
  advisories: Array.from({ length: 15 }, (_, i) => ({
    canonical: {
      Advisory: {
        ID: `GHSA-${String.fromCharCode(97 + i)}bcd-${1000 + i}`,
        Aliases: [`CVE-2024-${4000 + i}`],
        Summary: VULN_INTEL_TITLES[i],
        CVSSVector: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`,
        CVSSScore: [9.8, 8.6, 8.1, 6.5, 4.3, 9.1, 7.5, 8.8, 9.0, 5.4, 7.8, 7.2, 5.9, 6.1, 4.8][i],
      },
      Status: (['active', 'active', 'active', 'active', 'resolved'])[i % 5],
      KEV: i < 3,
      EPSS: [0.92, 0.78, 0.65, 0.45, 0.12, 0.88, 0.55, 0.71, 0.83, 0.33, 0.61, 0.48, 0.22, 0.31, 0.08][i],
      PublicExploit: i < 5,
      ActiveExploitation: i < 2,
      Sources: ['osv', 'nvd'].slice(0, 1 + (i % 2)),
    },
    revision: 1 + (i % 3),
    changed_fields: ['severity', 'affected'],
    sync_run_ids: [`run-${i + 1}`],
    changed_at: new Date(Date.now() - i * 86400_000).toISOString(),
    active_affected_count: [5, 3, 4, 2, 1, 6, 2, 3, 4, 1, 2, 3, 1, 2, 0][i],
    affected_asset_count: [3, 2, 2, 1, 1, 3, 1, 2, 2, 1, 1, 2, 1, 1, 0][i],
    affected_component_count: [8, 5, 6, 3, 2, 9, 4, 5, 7, 2, 3, 4, 2, 3, 0][i],
    risk_priority: [1, 1, 2, 2, 3, 1, 2, 1, 1, 3, 2, 2, 3, 3, 4][i],
    previous_risk_priority: [1, 2, 2, 3, 3, 1, 3, 2, 1, 3, 2, 3, 3, 4, 4][i],
    risk_trend: (['rising', 'stable', 'stable', 'falling', 'stable'])[i % 5],
    risk_score: [95, 82, 78, 55, 30, 91, 68, 80, 88, 40, 65, 52, 28, 35, 15][i],
    risk_score_change: [5, 0, -3, -8, 0, 2, -5, 0, 3, 0, -2, -4, 0, -1, 0][i],
    detection_states: ['detected'],
    action_states: i < 5 ? ['open'] : ['resolved'],
    last_evaluation: new Date(Date.now() - i * 3600_000).toISOString(),
  })),
  sources: [{ adapter: 'osv', enabled: true, last_sync: HOUR_AGO, state: 'succeeded' }, { adapter: 'nvd', enabled: true, last_sync: DAY_AGO, state: 'succeeded' }, { adapter: 'cisa_kev', enabled: true, last_sync: HOUR_AGO, state: 'succeeded' }],
}

// --- Audit Log ---
const AUDIT_LOG = Array.from({ length: 25 }, (_, i) => ({
  id: `audit-${String(i + 1).padStart(3, '0')}`,
  actor: ['admin', 'alice', 'system', 'bob', 'scanner'][i % 5],
  action: ['engagement.create', 'scan.start', 'finding.triage', 'engagement.transition', 'team.invite', 'scan.complete', 'sla.assess', 'agent.enroll', 'review.decide', 'project.analyze'][i % 10],
  target: ['eng-001', 'scan-042', 'finding-118', 'eng-002', 'user-003', 'scan-043', 'sla-policy-1', 'agent-001', 'review-77', 'proj-synapse'][i % 10],
  metadata: [
    { engagement: 'synapse-ce-audit', status: 'created' },
    { engine: 'synapse-match', scope: 'repo' },
    { verdict: 'false_positive', confidence: '0.92' },
    { from: 'active', to: 'completed' },
    { email: 'bob@synapse.local', role: 'viewer' },
    { duration_ms: '45200', findings: '18' },
    { policy: 'default-30d', result: 'pass' },
    { version: '0.9.4', platform: 'linux/amd64' },
    { decision: 'retain', reason: 'confirmed vulnerability' },
    { language: 'go', issues: '12', hotspots: '3' },
  ][i % 10] as Record<string, string>,
  at: new Date(Date.now() - i * 2700_000).toISOString(),
  hash: `sha256:${Math.random().toString(36).slice(2, 14)}`,
  previous_hash: i === 0 ? undefined : `sha256:${Math.random().toString(36).slice(2, 14)}`,
}))

// --- Team ---
const TEAM_MEMBERS = [
  { id: 'user-001', name: 'Admin User', role: 'admin', disabled: false, createdAt: MONTH_AGO },
  { id: 'user-002', name: 'Alice Security', role: 'admin', disabled: false, createdAt: MONTH_AGO },
  { id: 'user-003', name: 'Bob DevOps', role: 'member', disabled: false, createdAt: WEEK_AGO },
  { id: 'user-004', name: 'Charlie Analyst', role: 'member', disabled: false, createdAt: WEEK_AGO },
  { id: 'user-005', name: 'Diana Pentester', role: 'member', disabled: false, createdAt: DAY_AGO },
  { id: 'user-006', name: 'Eve Auditor', role: 'member', disabled: true, createdAt: MONTH_AGO },
]

// ============================================================================
// HANDLERS
// ============================================================================

// --- Net-new dashboard surfaces (#832 extract): write-up drafts, coverage windows ---
const WRITEUP_DRAFTS = [
  {
    ID: 'draft-001', EngagementID: 'eng-001', FindingID: 'finding-001',
    Description: 'The application deserializes untrusted session data with a permissive type resolver, allowing an attacker who controls a cookie to instantiate arbitrary gadget chains.',
    Remediation: 'Pin the deserializer to an allow-list of expected types and sign session payloads. Reject any type outside the allow-list before construction.',
    State: 'proposed', ProposedBy: 'agent:writer-01', DecidedBy: '', CreatedAt: HOUR_AGO, UpdatedAt: HOUR_AGO,
  },
  {
    ID: 'draft-002', EngagementID: 'eng-001', FindingID: 'finding-003',
    Description: 'Reflected XSS in the search parameter; the value is echoed into an HTML attribute without encoding.',
    Remediation: 'Context-encode the parameter for the HTML-attribute sink and add a strict Content-Security-Policy.',
    State: 'accepted', ProposedBy: 'agent:writer-01', DecidedBy: 'alice', CreatedAt: DAY_AGO, UpdatedAt: HOUR_AGO,
  },
]

const COVERAGE_WINDOWS = [
  {
    asset_id: 'ba-001', agent_id: 'agent-001', host_id: 'host-web-01',
    since: DAY_AGO, until: NOW, input_digest: 'sha256:9f1c0a44e7b2', revision: 'rev-0042', created_at: NOW,
    states: [
      { class: 'process', host_id: 'host-web-01', agent_id: 'agent-001', state: 'covered', reason: '', since: DAY_AGO },
      { class: 'network', host_id: 'host-web-01', agent_id: 'agent-001', state: 'covered', reason: '', since: DAY_AGO },
      { class: 'file', host_id: 'host-web-01', agent_id: 'agent-001', state: 'degraded', reason: 'sampling above target', since: HOUR_AGO },
      { class: 'privilege', host_id: 'host-web-01', agent_id: 'agent-001', state: 'covered', reason: '', since: DAY_AGO },
    ],
    sampled_count: 18420, truncated_count: 12, dropped_count: 3, gap_count: 1, batch_count: 96,
    coverage: { process: 1, network: 1, file: 1, privilege: 1, reasons: ['file sensor above sampling target for 42m'] },
  },
  {
    asset_id: 'ba-002', agent_id: 'agent-002', host_id: 'host-db-02',
    since: WEEK_AGO, until: DAY_AGO, input_digest: 'sha256:1abed3390f77', revision: 'rev-0031', created_at: DAY_AGO,
    states: [
      { class: 'process', host_id: 'host-db-02', agent_id: 'agent-002', state: 'covered', reason: '', since: WEEK_AGO },
      { class: 'network', host_id: 'host-db-02', agent_id: 'agent-002', state: 'blind', reason: 'ebpf program failed to load', since: DAY_AGO },
      { class: 'file', host_id: 'host-db-02', agent_id: 'agent-002', state: 'covered', reason: '', since: WEEK_AGO },
      { class: 'privilege', host_id: 'host-db-02', agent_id: 'agent-002', state: 'covered', reason: '', since: WEEK_AGO },
    ],
    sampled_count: 9280, truncated_count: 0, dropped_count: 141, gap_count: 2, batch_count: 44,
    coverage: { process: 1, network: 0, file: 1, privilege: 1, reasons: ['network class blind: ebpf load failure', 'kernel 5.4 lacks BTF'] },
  },
]

// ============================================================================
// NOTIFICATION TEMPLATES (#1373) — an in-memory store so the editor can be exercised in dev.
// ============================================================================
const NOTIFICATION_EVENT_TYPES = [
  {
    type: 'incident.created', label: 'Incident created', schema_version: 1, subject_kind: 'incident', has_engagement: true,
    has_severity: true, has_team: false, has_lead_time: false, filters: ['min_severity', 'engagement_ids'], max_data_class: 'summary',
    mandatory: false, operator_only: false,
    variables: [
      { name: 'title', class: 'signal', description: 'Incident title as the analyst wrote it', list_cap: 0 },
      { name: 'severity', class: 'signal', description: 'Incident severity: critical, high, medium, low or info', list_cap: 0 },
      { name: 'affected_assets', class: 'summary', description: 'Assets the incident touches', list_cap: 50 },
    ],
  },
  {
    type: 'vulnerability_action.created', label: 'Vulnerability action created', schema_version: 1, subject_kind: 'vulnerability_action',
    has_engagement: true, has_severity: true, has_team: false, has_lead_time: false, filters: ['min_severity', 'action_types', 'engagement_ids'],
    max_data_class: 'summary', mandatory: false, operator_only: false, variables: [] as Array<{ name: string; class: string; description: string; list_cap: number }>,
  },
]

interface MockTemplateVersion { version: number; fields: Record<string, string>; checksum: string; created_at: string; created_by: string }
interface MockTemplate {
  id: string; name: string; event_type: string; family: string; locale: string; status: 'draft' | 'active' | 'archived'
  active_version: number; revision: number; created_at: string; updated_at: string; versions: MockTemplateVersion[]
}

function mockTemplateVersion(version: number, fields: Record<string, string>): MockTemplateVersion {
  return { version, fields, checksum: `mock-${version}`, created_at: new Date().toISOString(), created_by: 'admin@dev' }
}

const TEMPLATE_STORE: MockTemplate[] = [
  {
    id: 'tpl-incident-chat', name: 'Incident alert for chat', event_type: 'incident.created', family: 'chat', locale: 'en',
    // v2 renders and v3 is a saved, not yet activated edit, so the version history (#1375) has a diff to show.
    status: 'active', active_version: 2, revision: 4, created_at: WEEK_AGO, updated_at: HOUR_AGO,
    versions: [
      { ...mockTemplateVersion(1, { title: 'New incident', body: 'Open the console for details.' }), created_at: WEEK_AGO },
      { ...mockTemplateVersion(2, { title: '{{.severity}}: {{.title}}', body: 'A new incident was opened.\nOpen the console for details.' }), created_at: DAY_AGO },
      {
        ...mockTemplateVersion(3, {
          title: '{{.severity}}: {{.title}}',
          body: 'A new incident was opened by the detection pipeline.\nAffected assets are listed in the console.\nOpen the console for details.',
        }),
        created_at: HOUR_AGO,
      },
    ],
  },
  {
    id: 'tpl-any-email', name: 'Plain email for every event', event_type: '*', family: 'email', locale: '*',
    status: 'draft', active_version: 0, revision: 1, created_at: HOUR_AGO, updated_at: HOUR_AGO,
    versions: [{ ...mockTemplateVersion(1, { subject: 'Synapse notification', body: 'Something happened. Open the console.' }), created_at: HOUR_AGO }],
  },
]

function templateHead(t: MockTemplate) {
  return {
    tenant_id: 'tenant-dev', id: t.id, name: t.name, event_type: t.event_type, family: t.family, locale: t.locale, status: t.status,
    latest_version: t.versions.length, active_version: t.active_version, revision: t.revision,
    created_at: t.created_at, created_by: 'admin@dev', updated_at: t.updated_at, updated_by: 'admin@dev',
  }
}

function templateDetail(t: MockTemplate) {
  const wrap = (v: MockTemplateVersion | undefined) => (v ? { ...v, tenant_id: 'tenant-dev', template_id: t.id } : undefined)
  return { ...templateHead(t), latest: wrap(t.versions[t.versions.length - 1]), active: wrap(t.versions.find((v) => v.version === t.active_version)) }
}

/** Mirrors the engine's unknown_variable rejection for any variable the catalog does not declare. */
function mockTemplateRejection(fields: Record<string, string>, eventType: string) {
  const known = eventType === '*'
    ? NOTIFICATION_EVENT_TYPES.reduce<string[]>((names, spec, index) => {
        const own = spec.variables.map((v) => v.name)
        return index === 0 ? own : names.filter((name) => own.includes(name))
      }, [])
    : (NOTIFICATION_EVENT_TYPES.find((spec) => spec.type === eventType)?.variables ?? []).map((v) => v.name)
  for (const [field, source] of Object.entries(fields)) {
    const lines = source.split('\n')
    for (let index = 0; index < lines.length; index++) {
      for (const match of lines[index].matchAll(/\{\{\s*\.([A-Za-z_][A-Za-z0-9_]*)/g)) {
        if (!known.includes(match[1])) {
          return {
            error: `template field "${field}" is invalid for event type ${eventType}: unknown_variable at line ${index + 1}: ${match[1]}`,
            field, event_type: eventType, code: 'unknown_variable', line: index + 1,
          }
        }
      }
    }
  }
  return null
}

const RESPONSE_HALT_STATUS = { dispatch_halt: 'confirmed', generation: 1, pending_verification: [], verification_known: true }

export const handlers = [
  ...ticketingHandlers,
  // --- Auth (BFF) ---
  // discoverSession() calls GET /api/auth/session and expects an authenticated
  // session with a CSRF token; without this handler the request falls through to
  // the Vite SPA fallback (index.html) and JSON.parse throws.
  http.get('/api/auth/session', () => HttpResponse.json({ authenticated: true, csrf_token: 'mock-csrf-token' })),
  http.get('/api/auth/enterprise/context', () => HttpResponse.json({ enabled: false })),
  http.post('/api/auth/logout', () => new HttpResponse(null, { status: 204 })),
  http.get('/api/v1/aup', () => HttpResponse.json({ version: '1.0', accepted: true, accepted_at: NOW })),
  http.post('/api/v1/aup/accept', () => HttpResponse.json({ ok: true })),

  // --- Optional-subsystem catalog ---
  http.get('/api/v1/capabilities', () => HttpResponse.json({ capabilities: CAPABILITIES })),

  // Engine detection-accuracy trend (#860 D8.6). Newest first; a small precision improvement across runs.
  http.get('/api/v1/engine/accuracy', () => {
    const metrics = (tp: number, fp: number, fn: number) => {
      const precision = tp + fp === 0 ? 1 : tp / (tp + fp)
      const recall = tp + fn === 0 ? 1 : tp / (tp + fn)
      const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall)
      return { true_positives: tp, false_positives: fp, false_negatives: fn, precision, recall, f1, false_discovery_rate: 1 - precision, false_negative_rate: 1 - recall }
    }
    const run = (id: string, ranAt: string, tp: number, fp: number, fn: number) => ({
      id,
      ran_at: ranAt,
      corpus_version: 'detection-golden-v1',
      schema_version: 'synapse-accuracy-report-v1',
      cases: 9,
      overall: metrics(tp, fp, fn),
      groups: [
        { group: 'npm', cases: 3, metrics: metrics(4, fp > 0 ? 1 : 0, 0) },
        { group: 'PyPI', cases: 3, metrics: metrics(3, 0, fn) },
        { group: 'Go', cases: 3, metrics: metrics(3, 0, 0) },
      ],
    })
    return HttpResponse.json({
      runs: [
        run('acc-3', '2026-01-03T02:00:00Z', 10, 0, 0),
        run('acc-2', '2026-01-02T02:00:00Z', 10, 1, 0),
        run('acc-1', '2026-01-01T02:00:00Z', 9, 1, 1),
      ],
      findings: [
  { id: 'iss-001', kind: 'issue', rule_key: 'go:S1001', rule_name: 'SQL injection', type: 'vulnerability', severity: 'critical', detection_status: 'open', current_status: null, message: 'Potential SQL injection in query builder', location: { file: 'internal/handlers/user.go', start_line: 42, end_line: 42, start_column: 12, end_column: 45 }, new: true },
      ],
      capabilities: { source: true, unified_diff: true, split_diff: false, line_coverage: true },
    })
  }),

  // Source-control connectors (Settings → Connectors). Token is never returned.
  http.get('/api/v1/connectors', () => HttpResponse.json({ connectors: [
    { id: 'conn-1', name: 'Production GitHub', provider: 'github', host: 'github.com', username: 'x-access-token', auth_kind: 'pat', created_at: WEEK_AGO, updated_at: WEEK_AGO },
    { id: 'conn-2', name: 'Internal GitLab', provider: 'gitlab', host: 'gitlab.corp.internal', username: 'oauth2', auth_kind: 'pat', api_base: 'https://gitlab.corp.internal/api/v4', created_at: MONTH_AGO, updated_at: MONTH_AGO },
  ] })),
  http.post('/api/v1/connectors', async ({ request }) => {
    const b = (await request.json()) as any
    return HttpResponse.json({ id: 'conn-new', name: b?.name ?? '', provider: b?.provider ?? 'generic', host: b?.host ?? '', username: b?.username || 'x-access-token', auth_kind: 'pat', api_base: b?.api_base ?? '', created_at: NOW, updated_at: NOW }, { status: 201 })
  }),
  http.delete('/api/v1/connectors/:id', () => new HttpResponse(null, { status: 204 })),

  // Blue-team governed response (#425) + kill switch.
  http.get('/api/v1/blueteam/response', () => HttpResponse.json({ responses: [
    { id: 'resp-1', kind: 'isolate_host', target: 'host-web-01', state: 'applied', approver: 'alice', verification: 'succeeded', evidence_id: 'ev-9' },
    { id: 'resp-2', kind: 'stop_process', target: 'host-db-02', state: 'pending', approver: 'bob' },
    { id: 'resp-3', kind: 'quarantine_file', target: 'host-web-01', state: 'reverted', approver: 'alice', verification: 'succeeded' },
  ] })),
  http.post('/api/v1/blueteam/engagements/:id/response/plan', async ({ request }) => {
    const b = (await request.json()) as any
    return HttpResponse.json({ kind: b?.kind ?? 'isolate_host', target: b?.target ?? '', steps: [
      { label: `apply ${b?.kind ?? 'isolate_host'}`, argv: ['synapse-agent-response', String(b?.kind ?? 'isolate_host').replaceAll('_', '-'), b?.target ?? ''], blast_radius: 'host' },
      { label: 'reverse via allow', argv: ['synapse-agent-response', 'restore', b?.target ?? ''], blast_radius: 'host' },
    ] })
  }),
  http.post('/api/v1/blueteam/engagements/:id/response/apply', async ({ request }) => {
    const b = (await request.json()) as any
    return HttpResponse.json({ id: 'resp-new', kind: b?.kind ?? 'isolate_host', target: b?.target ?? '', state: 'pending', approver: 'you' }, { status: 202 })
  }),
  http.post('/api/v1/blueteam/response/:id/revert', () => HttpResponse.json({ id: 'resp-1', kind: 'isolate_host', target: 'host-web-01', state: 'reverted', approver: 'alice' })),
  http.post('/api/v1/redteam/halt', () => HttpResponse.json({ halted: true, within_bound: true, duration_ms: 42, orders_halted: ['ord-1'], chains_halted: [], response_halt: { ...RESPONSE_HALT_STATUS, halted: 0, failures: 0 } })),
  http.get('/api/v1/blueteam/response/halt', () => HttpResponse.json(RESPONSE_HALT_STATUS)),

  // --- Attack paths (tenant-wide). Nested asset.Asset / finding.Finding carry no JSON tags, so they are
  //     PascalCase on the wire; the mapper reads both cases. ---
  http.get('/api/v1/attack-paths', () =>
    HttpResponse.json({
      paths: [
        {
          id: 'ap-confident-1',
          confident: true,
          uncertainties: [],
          nodes: [
            { asset: { asset: { ID: 'a-edge', TenantID: 'tenant-dev', Kind: 'host', Key: 'edge-gw-01', Name: 'edge-gw-01' } } },
            { asset: { asset: { ID: 'a-api', TenantID: 'tenant-dev', Kind: 'container_image', Key: 'sha256:api', Name: 'checkout-api' } } },
            { finding: { input: { target: { ID: 'f-1', Kind: 'canonical' }, finding: { ID: 'f-1', Title: 'CVE-2026-1337 RCE in checkout-api', Severity: 'critical' }, reachability: 'reachable', confirmed: true, external: false } } },
          ],
          steps: [
            { from: 'a-edge', to: 'a-api', kind: 'routes_to', observed: true, toFinding: false, evidence: [{ producer: 'recon', provenance: 'ev-101', confidence: 'observed' }] },
            { from: 'a-api', to: 'f-1', kind: 'hosts_finding', observed: true, toFinding: true, evidence: [{ producer: 'sca', provenance: 'ev-102', confidence: 'observed' }] },
          ],
        },
        {
          id: 'ap-inferred-2',
          confident: false,
          uncertainties: ['inferred_edge', 'unconfirmed_reachability'],
          nodes: [
            { asset: { asset: { ID: 'a-edge', TenantID: 'tenant-dev', Kind: 'host', Key: 'edge-gw-01', Name: 'edge-gw-01' } } },
            { finding: { input: { target: { ID: 'f-2', Kind: 'canonical' }, finding: { ID: 'f-2', Title: 'Exposed admin console', Severity: 'high' }, reachability: 'reachable', confirmed: false, external: false } } },
          ],
          steps: [
            { from: 'a-edge', to: 'f-2', kind: 'exposes', observed: false, toFinding: true, evidence: [{ producer: 'inference', provenance: 'ev-201', confidence: 'inferred' }] },
          ],
        },
      ],
      bounds: { maxLength: 8, maxPaths: 100, maxDuration: 0, truncated: false, lengthHit: false, pathsHit: false, targetPathsHit: false, findingPathsHit: false, wallClockHit: false },
    }),
  ),

  // --- SLA remediation policy (tenant-wide). Durations are int64 nanoseconds. ---
  http.get('/api/v1/sla/policies', () => HttpResponse.json({ active: SLA_POLICY, policies: [SLA_POLICY] })),
  http.post('/api/v1/sla/policies', async ({ request }) => {
    const b = (await request.json().catch(() => ({}))) as { config?: unknown }
    return HttpResponse.json(
      { policy: { ...SLA_POLICY, config: b?.config ?? SLA_POLICY.config, created_by: 'you', created_at: NOW }, created: true },
      { status: 201 },
    )
  }),

  // --- Offensive policy register (read-only). ---
  http.get('/api/v1/redteam/policy', () =>
    HttpResponse.json({
      legal_review: { reviewed: true, date: '2026-08-01', owner: 'security-lead', counsel_reviewed: true, counsel_date: '2026-08-04' },
      techniques: [
        { technique: 'recon.port_scan', taxonomy_ref: 'TA0043', disruption: 'none', reversibility: 'reversible', risk_class: 'low', approval: 'auto', blast_radius: 'read_only', production_safe: true, prohibited: false },
        { technique: 'access.credential_spray', taxonomy_ref: 'T1110.003', disruption: 'low', reversibility: 'reversible', risk_class: 'medium', approval: 'operator', blast_radius: 'state_changing', production_safe: false, prohibited: false },
        { technique: 'impact.service_stop', taxonomy_ref: 'T1489', disruption: 'high', reversibility: 'reversible', risk_class: 'high', approval: 'dual_control', blast_radius: 'state_changing', production_safe: false, prohibited: false },
        { technique: 'impact.data_destruction', taxonomy_ref: 'T1485', disruption: 'high', reversibility: 'irreversible', risk_class: 'prohibited', approval: '', blast_radius: 'destructive', production_safe: false, prohibited: true },
      ],
      prohibited: 1,
      production_safe: 1,
    }),
  ),

  // --- Dashboard ---
  http.get('/api/v1/dashboard/security-operations', () => HttpResponse.json(DASHBOARD)),

  // --- Engagements ---
  http.get('/api/v1/engagements', () => HttpResponse.json(ENGAGEMENTS)),
  http.get('/api/v1/engagements/:id', ({ params }) => {
    const eng = ENGAGEMENTS.find(e => e.id === params.id) ?? ENGAGEMENTS[0]
    return HttpResponse.json(eng)
  }),
  // A real backend answers 404 here when nothing was published, which is the correct contract and a
  // poor demo: the code viewer then shows "source unavailable" on the screen a visitor most wants to
  // see. The playground publishes a package so the preview works; dev keeps the 404 so the empty
  // state stays reachable while it is being worked on.
  http.get('/api/v1/engagements/:id/source', ({ params }) =>
    import.meta.env.VITE_PLAYGROUND === '1'
      ? HttpResponse.json({
          version_id: 'srcv-2f8a10c4',
          associated_by: 'ci@synapse',
          associated_at: HOUR_AGO,
          filename: 'synapse-ce-9f1c2b7.tar.zst',
          size: 4_718_592,
          sha256: '9f1c2b7d4e5a6f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708',
          target: `engagement:${params.id}`,
          uploaded_by: 'ci@synapse',
          uploaded_at: HOUR_AGO,
        })
      : new HttpResponse(null, { status: 404 }),
  ),
  // Creating used to answer with the first existing engagement, so the list total never moved and
  // searching for the name just submitted returned nothing. The playground keeps the new record in
  // memory for the session instead, so the result of the action is visible. Reset clears it.
  http.post('/api/v1/engagements', async ({ request }) => {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>
    const name = typeof body.name === 'string' && body.name.trim() ? body.name.trim() : 'untitled-engagement'
    if (import.meta.env.VITE_PLAYGROUND !== '1') return HttpResponse.json(ENGAGEMENTS[0])
    const now = new Date().toISOString()
    const created = {
      ...ENGAGEMENTS[0],
      id: `eng-${String(ENGAGEMENTS.length + 1).padStart(3, '0')}`,
      name,
      client: typeof body.client === 'string' && body.client ? body.client : 'Playground',
      status: 'active',
      findings_count: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      last_scan_date: null,
      last_scan_status: '',
      scope: (body.scope as { in_scope: unknown[]; out_of_scope: unknown[] }) ?? { in_scope: [], out_of_scope: [] },
      created_at: now,
      updated_at: now,
    }
    ENGAGEMENTS.push(created as unknown as (typeof ENGAGEMENTS)[number])
    return HttpResponse.json(created, { status: 201 })
  }),
  http.patch('/api/v1/engagements/:id', ({ params }) => {
    const eng = ENGAGEMENTS.find(e => e.id === params.id) ?? ENGAGEMENTS[0]
    return HttpResponse.json(eng)
  }),
  http.put('/api/v1/engagements/:id/offensive-roe', async ({ params, request }) => {
    const eng = ENGAGEMENTS.find(e => e.id === params.id) ?? ENGAGEMENTS[0]
    const body = (await request.json()) as {
      customer_contact?: string; emergency_contact?: string; risk_ceiling?: string; exclusions_checked?: boolean
    }
    return HttpResponse.json({
      ...eng,
      offensive_roe: {
        customer_contact: body.customer_contact ?? '',
        emergency_contact: body.emergency_contact ?? '',
        risk_ceiling: body.risk_ceiling ?? '',
        exclusions_checked: body.exclusions_checked ?? false,
      },
    })
  }),

  // --- Engagement Findings (raw PascalCase array -- mapFinding expects this) ---
  http.get('/api/v1/engagements/:id/findings', () => HttpResponse.json(FINDINGS)),

  // --- Engagement Scan ---
  http.get('/api/v1/engagements/:id/sbom', ({ params }) =>
    import.meta.env.VITE_PLAYGROUND === '1'
      ? HttpResponse.json({
          id: 'sbom-7c21',
          engagement_id: params.id,
          filename: 'synapse-ce.cdx.json',
          format: 'CycloneDX',
          spec_version: '1.6',
          target_ref: 'git+https://github.com/KKloudTarus/synapse-ce@9f1c2b7',
          component_count: 52,
          dependency_count: 40,
          sha256: 'abc123def4567890abc123def4567890abc123def4567890abc123def4567890',
          created_by: 'ci@synapse',
          created_at: HOUR_AGO,
        })
      : new HttpResponse(null, { status: 404 }),
  ),
  // 404 matches the real backend (ErrNotFound) when no job exists. A 200 with a
  // null body made mapScanJob(null) throw on every poll tick.
  // The playground answers a terminal job instead, so the screen shows a finished run rather than an
  // empty state. The status must stay terminal: a running job puts the UI into a poll that never ends.
  http.get('/api/v1/engagements/:id/scan-status', ({ params }) =>
    import.meta.env.VITE_PLAYGROUND === '1'
      ? HttpResponse.json({
          id: 'scan-9d41',
          engagement_id: params.id,
          target: 'git+https://github.com/KKloudTarus/synapse-ce@9f1c2b7',
          kind: 'git',
          status: 'succeeded',
          stage: 'done',
          progress: 100,
          started_at: HOUR_AGO,
          finished_at: NOW,
          error: '',
          debug_events: [],
        })
      : new HttpResponse(null, { status: 404 }),
  ),
  http.get('/api/v1/engagements/:id/scan-runs/compare', () =>
    HttpResponse.json({
      run_a: SCAN_RUNS[0],
      run_b: SCAN_RUNS[1],
      added: [],
      removed: ['pkg:npm/lodash@4.17.20|CVE-2021-23337'],
      unchanged: 2,
      explanation: [
        'advisory-db changed: "v5@2026-02-20" -> "v5@2026-01-20"',
        'vuln-db snapshot changed: "osv.dev@2026-02-20T00:00:00Z" -> "osv.dev@2026-01-20T00:00:00Z"',
      ],
    }),
  ),
  http.get('/api/v1/engagements/:id/scan-runs', () => HttpResponse.json(SCAN_RUNS)),
  http.get('/api/v1/engagements/:id/purple-coverage', ({ request }) => {
    const url = new URL(request.url)
    if (url.searchParams.get('run')) return HttpResponse.json({ work_items: PURPLE_WORK_ITEMS })
    return HttpResponse.json({ coverage: PURPLE_COVERAGE })
  }),
  http.post('/api/v1/engagements/:id/exploitation/rehearsals', async ({ request }) => {
    const body = (await request.json().catch(() => ({}))) as { steps?: unknown[] }
    const n = Array.isArray(body.steps) ? body.steps.length : 0
    return HttpResponse.json({ chain_id: 'chain-mock', state: 'succeeded', steps: n, simulated: true })
  }),
  http.post('/api/v1/engagements/:id/emulation', async ({ request }) => {
    const body = (await request.json().catch(() => ({}))) as { target?: string }
    // demu.Run carries no json tags, so the keys are the capitalized Go field names.
    return HttpResponse.json({
      run: {
        ID: 'emu-run-mock',
        Target: body.target ?? 'asset-1',
        Coverage: [
          { TechniqueID: 'T1059', Executed: true },
          { TechniqueID: 'T1071.001', Executed: true },
          { TechniqueID: 'T1003', Executed: false },
        ],
      },
      coverage: { Coverage: [], Bonus: [], Gaps: [] },
    })
  }),
  http.get('/api/v1/engagements/:id/risk-stories', () => HttpResponse.json({ stories: RISK_STORIES })),
  http.get('/api/v1/engagements/:id/credentials', () =>
    HttpResponse.json([
      { name: 'registry_token', created_at: WEEK_AGO, updated_at: DAY_AGO },
      { name: 'github_pat', created_at: MONTH_AGO, updated_at: MONTH_AGO },
    ]),
  ),
  http.post('/api/v1/engagements/:id/credentials', async ({ request }) => {
    const body = (await request.json().catch(() => ({}))) as { name?: string }
    return HttpResponse.json({ name: body?.name ?? '', status: 'stored' }, { status: 201 })
  }),
  http.delete('/api/v1/engagements/:id/credentials/:name', () => new HttpResponse(null, { status: 204 })),
  http.get('/api/v1/vulnerability/reconcile-runs/:id', () => HttpResponse.json(RECONCILE_RUN)),
  http.get('/api/v1/vulnerability/reconcile-runs/:id/diffs', ({ request }) => {
    const cls = new URL(request.url).searchParams.get('class')
    const items = cls ? RECONCILE_DIFFS.filter((d) => d.class === cls) : RECONCILE_DIFFS
    return HttpResponse.json({ items, next: null })
  }),
  http.get('/api/v1/engagements/:id/vulnerability/occurrences', () => HttpResponse.json({ items: ENG_VULN_OCCURRENCES, next: null })),
  http.get('/api/v1/engagements/:id/vulnerability/actions', () => HttpResponse.json({ items: ENG_VULN_ACTIONS, next: null })),
  http.post('/api/v1/engagements/:id/vulnerability/actions/:aid/acknowledge', ({ params }) =>
    HttpResponse.json({ ...(ENG_VULN_ACTIONS.find((a) => a.id === params.aid) ?? ENG_VULN_ACTIONS[0]), id: params.aid, status: 'acknowledged' }),
  ),
  http.post('/api/v1/engagements/:id/vulnerability/actions/:aid/resolve', ({ params }) =>
    HttpResponse.json({ ...(ENG_VULN_ACTIONS.find((a) => a.id === params.aid) ?? ENG_VULN_ACTIONS[0]), id: params.aid, status: 'resolved' }),
  ),
  http.get('/api/v1/engagements/:id/scan', () => HttpResponse.json(SCAN_RESULT)),
  http.post('/api/v1/sca/scans', () => HttpResponse.json({ id: 'job-mock', engagement_id: 'eng-001', target: 'https://github.com/KKloudTarus/synapse-ce.git', kind: 'git', status: 'complete', stage: 'done', progress: 100, error: '', started_at: new Date(Date.now() - 300000).toISOString(), finished_at: NOW, debug_events: SCAN_RESULT.debug_events })),

  // --- Engagement SLA (returns { slas: [...] }) ---
  http.get('/api/v1/engagements/:id/slas', () => HttpResponse.json({ slas: SLA_ITEMS })),
  http.get('/api/v1/engagements/:id/slas/:fid', () => HttpResponse.json(SLA_ITEMS[0])),
  http.get('/api/v1/engagements/:id/slas/:fid/assessments', () => HttpResponse.json({ assessments: [SLA_ITEMS[0].assessment] })),
  http.get('/api/v1/engagements/:id/slas/:fid/events', () => HttpResponse.json({ events: [
    { tenant_id: 't1', id: 'ev-1', engagement_id: 'eng-001', finding_id: 'finding-001', assessment_id: 'sla-001', from: 'open', to: 'mitigating', reason: 'WAF rule deployed', compensating_control: 'WAF block rule', acceptance_expires_at: null, actor: 'alice', before_version: 1, after_version: 2, at: HOUR_AGO },
  ] })),

  // --- Engagement Evidence ---
  http.get('/api/v1/engagements/:id/evidence', () => HttpResponse.json({
    items: [
      { ID: 'ev-001', Kind: 'scan_result', Content: '', Hash: 'sha256:a1b2c3d4e5f6', PreviousHash: '', StorageRef: 's3://evidence/eng-001/scan-001.json', CreatedBy: 'system', CreatedAt: HOUR_AGO },
      { ID: 'ev-002', Kind: 'finding_triage', Content: '', Hash: 'sha256:f6e5d4c3b2a1', PreviousHash: 'sha256:a1b2c3d4e5f6', StorageRef: 's3://evidence/eng-001/triage-001.json', CreatedBy: 'ai-triage', CreatedAt: HOUR_AGO },
      { ID: 'ev-003', Kind: 'recon_output', Content: '', Hash: 'sha256:112233445566', PreviousHash: 'sha256:f6e5d4c3b2a1', StorageRef: 's3://evidence/eng-001/recon-nmap-001.txt', CreatedBy: 'recon-agent', CreatedAt: DAY_AGO },
      { ID: 'ev-004', Kind: 'manual_capture', Content: '', Hash: 'sha256:aabbccddeeff', PreviousHash: 'sha256:112233445566', StorageRef: 's3://evidence/eng-001/screenshot-001.png', CreatedBy: 'admin', CreatedAt: DAY_AGO },
      { ID: 'ev-005', Kind: 'report_generated', Content: '', Hash: 'sha256:998877665544', PreviousHash: 'sha256:aabbccddeeff', StorageRef: 's3://evidence/eng-001/report-v1.pdf', CreatedBy: 'system', CreatedAt: WEEK_AGO },
    ],
    intact: true,
    head: 'sha256:998877665544',
    verified: 5,
    error: '',
    attestation: { key_id: 'arn:aws:kms:us-east-1:123456789:key/mrk-abc', algorithm: 'ECDSA_SHA_384' },
  })),

  // --- Engagement Recon ---
  http.get('/api/v1/recon/tools', () => HttpResponse.json([
    { id: 'nmap', name: 'Nmap', description: 'Network port scanner', category: 'network', capabilities: ['port_scan', 'service_detection', 'os_fingerprint'] },
    { id: 'subfinder', name: 'Subfinder', description: 'Subdomain discovery', category: 'dns', capabilities: ['subdomain_enum'] },
    { id: 'nuclei', name: 'Nuclei', description: 'Template-based vulnerability scanner', category: 'vuln_scan', capabilities: ['cve_check', 'misconfig'] },
    { id: 'httpx', name: 'httpx', description: 'HTTP probe and tech fingerprint', category: 'web', capabilities: ['tech_detect', 'status_check'] },
    { id: 'ffuf', name: 'ffuf', description: 'Web fuzzer for content discovery', category: 'web', capabilities: ['dir_brute', 'vhost_brute'] },
  ])),
  http.get('/api/v1/engagements/:id/recon/runs', () => HttpResponse.json([
    { id: 'run-001', engagement_id: 'eng-001', tool: 'nmap', target: 'api.acme.io', status: 'complete', started_at: DAY_AGO, finished_at: DAY_AGO, output_lines: 42, findings_count: 3 },
    { id: 'run-002', engagement_id: 'eng-001', tool: 'subfinder', target: 'acme.io', status: 'complete', started_at: DAY_AGO, finished_at: DAY_AGO, output_lines: 18, findings_count: 8 },
    { id: 'run-003', engagement_id: 'eng-001', tool: 'nuclei', target: 'api.acme.io', status: 'running', started_at: HOUR_AGO, finished_at: null, output_lines: 120, findings_count: 0 },
  ])),

  // Plain dev retains its fixtures; playground setup handlers take precedence.
  http.get('/api/v1/engagements/:id/agent-sessions', () => HttpResponse.json([
    { id: 'sess-001', engagement_id: 'eng-001', status: 'complete', objective: 'Enumerate attack surface for api.acme.io', started_at: DAY_AGO, finished_at: DAY_AGO, steps: 8, findings_generated: 2 },
    { id: 'sess-002', engagement_id: 'eng-001', status: 'running', objective: 'Exploit identified SSRF vulnerability', started_at: HOUR_AGO, finished_at: null, steps: 3, findings_generated: 0 },
  ])),
  http.get('/api/v1/engagements/:id/agent-approvals', () => HttpResponse.json([
    { id: 'appr-001', session_id: 'sess-002', tool: 'curl', target: 'http://169.254.169.254/latest/meta-data/', rationale: 'Verify SSRF reaches IMDS', status: 'pending', requested_at: HOUR_AGO },
  ])),
  http.get('/api/v1/engagements/:id/agent-readiness', () => HttpResponse.json({ ready: true, reason: '', sandbox_healthy: true, tools_available: ['nmap', 'curl', 'nuclei', 'ffuf', 'subfinder'] })),
  http.get('/api/v1/engagements/:id/agent-sessions/:sid', () => HttpResponse.json({
    id: 'sess-001', engagement_id: 'eng-001', status: 'complete', objective: 'Enumerate attack surface',
    transcript: [
      { role: 'system', content: 'Agent initialized. Objective: enumerate attack surface for api.acme.io', timestamp: DAY_AGO },
      { role: 'agent', content: 'Running subfinder for subdomain enumeration...', timestamp: DAY_AGO },
      { role: 'tool', content: 'subfinder found 8 subdomains: api.acme.io, admin.acme.io, staging.acme.io...', timestamp: DAY_AGO },
      { role: 'agent', content: 'Running nmap port scan on discovered hosts...', timestamp: DAY_AGO },
      { role: 'tool', content: 'nmap: 3 hosts up, 12 open ports total. Notable: admin.acme.io:8080 (no TLS)', timestamp: DAY_AGO },
      { role: 'agent', content: 'Finding: admin panel exposed without TLS on port 8080. Generating finding...', timestamp: DAY_AGO },
    ],
    started_at: DAY_AGO, finished_at: DAY_AGO, steps: 8, findings_generated: 2,
  })),
  http.get('/api/v1/engagements/:id/agent-sessions/:sid/plan', () => HttpResponse.json({
    steps: [
      { id: 1, action: 'subdomain_enum', target: 'acme.io', status: 'complete', tool: 'subfinder' },
      { id: 2, action: 'port_scan', target: 'discovered hosts', status: 'complete', tool: 'nmap' },
      { id: 3, action: 'service_fingerprint', target: 'open ports', status: 'complete', tool: 'httpx' },
      { id: 4, action: 'vuln_scan', target: 'web services', status: 'pending', tool: 'nuclei' },
    ],
  })),
  http.get('/api/v1/engagements/:id/agent-sessions/:sid/decisions', () => HttpResponse.json([
    { id: 'd-1', session_id: 'sess-001', step: 2, decision: 'proceed', rationale: 'Non-intrusive port scan within RoE', tool: 'nmap', target: 'api.acme.io', decided_at: DAY_AGO },
  ])),

  // --- Engagement Code Quality ---
  http.get('/api/v1/engagements/:id/code-quality', () => HttpResponse.json({
    available: true,
    report: SCAN_RESULT.code_quality,
  })),

  // --- Writeups ---
  http.get('/api/v1/writeups', () => HttpResponse.json([
    { id: 'wu-001', title: 'SQL Injection via unsanitized input', severity: 'critical', cwe: 'CWE-89', body: '## Summary\nUser input concatenated directly into SQL query...', remediation: 'Use parameterized queries', references: ['https://owasp.org/Top10/A03_2021-Injection/'] },
    { id: 'wu-002', title: 'Reflected XSS in search parameter', severity: 'high', cwe: 'CWE-79', body: '## Summary\nUser-supplied search term reflected in response...', remediation: 'Apply output encoding', references: ['https://owasp.org/Top10/A03_2021-Injection/'] },
  ])),

  // --- Engagement Threat Model ---
  http.get('/api/v1/engagements/:id/threat-model', () => HttpResponse.json({
    engagement_id: 'eng-001',
    components: [
      { id: 'c1', name: 'Web Frontend', type: 'web_app', trust_zone: 'public' },
      { id: 'c2', name: 'API Gateway', type: 'service', trust_zone: 'dmz' },
      { id: 'c3', name: 'Auth Service', type: 'service', trust_zone: 'internal' },
      { id: 'c4', name: 'PostgreSQL', type: 'datastore', trust_zone: 'internal' },
      { id: 'c5', name: 'Redis Cache', type: 'datastore', trust_zone: 'internal' },
      { id: 'c6', name: 'S3 Evidence', type: 'datastore', trust_zone: 'cloud' },
    ],
    flows: [
      { id: 'f1', from: 'c1', to: 'c2', protocol: 'HTTPS', data: 'User requests', authenticated: true },
      { id: 'f2', from: 'c2', to: 'c3', protocol: 'gRPC/TLS', data: 'Auth tokens', authenticated: true },
      { id: 'f3', from: 'c2', to: 'c4', protocol: 'TLS/PostgreSQL', data: 'Queries', authenticated: true },
      { id: 'f4', from: 'c2', to: 'c5', protocol: 'TLS/Redis', data: 'Sessions', authenticated: true },
      { id: 'f5', from: 'c2', to: 'c6', protocol: 'HTTPS/S3', data: 'Evidence files', authenticated: true },
    ],
    trust_boundaries: [
      { id: 'tb1', name: 'Internet', components: ['c1'] },
      { id: 'tb2', name: 'DMZ', components: ['c2'] },
      { id: 'tb3', name: 'Internal', components: ['c3', 'c4', 'c5', 'c6'] },
    ],
    assets: [
      { id: 'a1', name: 'User credentials', sensitivity: 'high', location: 'c4' },
      { id: 'a2', name: 'API tokens', sensitivity: 'high', location: 'c3' },
      { id: 'a3', name: 'Scan evidence', sensitivity: 'medium', location: 'c6' },
    ],
    created_at: WEEK_AGO,
  })),

  // --- AI Triage Reviews ---
  http.get('/api/v1/ai-triage/reviews', ({ request }) => {
    const url = new URL(request.url)
    const severity = url.searchParams.get('severity')
    const cwe = url.searchParams.get('cwe')?.trim().toLowerCase()
    const project = url.searchParams.get('project')
    const state = url.searchParams.get('state')

    let list = [...REVIEWS]
    if (state && state !== 'all') {
      list = list.filter((r) => r.state === state)
    }
    if (severity && severity !== 'all') {
      list = list.filter((r) => r.severity === severity)
    }
    if (cwe) {
      list = list.filter((r) => r.cwe?.toLowerCase().includes(cwe) || r.title?.toLowerCase().includes(cwe))
    }
    if (project && project !== 'all') {
      list = list.filter((r) => r.project_id === project || r.engagement_id === project)
    }
    return HttpResponse.json({ reviews: list })
  }),
  http.get('/api/v1/ai-triage/reviews/:id', ({ params }) => {
    const r = REVIEWS.find(rv => rv.id === params.id) ?? REVIEWS[0]
    return HttpResponse.json(r)
  }),
  http.post('/api/v1/ai-triage/reviews/:id/claim', ({ params }) => {
    const r = REVIEWS.find(rv => rv.id === params.id)
    if (r) {
      r.owner = 'admin'
      r.version += 1
      return HttpResponse.json(r)
    }
    return new HttpResponse('Not found', { status: 404 })
  }),
  http.post('/api/v1/ai-triage/reviews/:id/decision', async ({ params, request }) => {
    const r = REVIEWS.find(rv => rv.id === params.id)
    const body = (await request.json()) as { decision: 'accept' | 'reject'; rationale: string }
    if (r) {
      r.state = body.decision === 'accept' ? 'accepted' : 'rejected'
      r.decided_by = 'admin'
      r.decision_rationale = body.rationale
      r.decided_at = new Date().toISOString()
      r.version += 1
      return HttpResponse.json(r)
    }
    return new HttpResponse('Not found', { status: 404 })
  }),

  // --- AI Triage Observability ---
  http.get('/api/v1/ai-triage/observability', () => HttpResponse.json(OBSERVABILITY)),

  // --- Current User ---
  http.get('/api/v1/me', () => HttpResponse.json({ id: 'user-001', username: 'admin', display_name: 'Admin User', email: 'admin@synapse.local', role: 'admin' })),

  // --- Assets ---
  // /assets is the TECHNICAL asset list (mapTechnicalAsset), which the asset graph, the chain
  // rehearsal tab and the purple coverage tab all read. The business-asset shape returned here left
  // the graph with edges pointing at nodes that did not exist, so it drew nothing. These ids are the
  // ones /assets/edges references.
  http.get('/api/v1/assets', () => HttpResponse.json(TECHNICAL_ASSETS)),
  http.get('/api/v1/assets/hosts', () => HttpResponse.json(FLEET_HOST_ROWS)),
  // Before /assets/:id on purpose: MSW matches handlers in order, and the parameterised route
  // otherwise answers /assets/edges with a single object, which the client reads as no edges.
  http.get('/api/v1/assets/edges', () =>
    HttpResponse.json([
      { TenantID: 'default', From: 'ta-host-web01', To: 'ta-wl-checkout', Kind: 'runs', Provenance: 'cluster-inventory', Confidence: 'observed' },
      { TenantID: 'default', From: 'ta-wl-checkout', To: 'ta-img-checkout', Kind: 'depends_on', Provenance: 'cluster-inventory', Confidence: 'observed' },
      { TenantID: 'default', From: 'ta-exposure-lb', To: 'ta-wl-checkout', Kind: 'exposes', Provenance: 'recon-1', Confidence: 'inferred' },
      { TenantID: 'default', From: 'ta-host-db01', To: 'ta-wl-orders', Kind: 'runs', Provenance: 'cluster-inventory', Confidence: 'observed' },
      { TenantID: 'default', From: 'ta-wl-orders', To: 'ta-img-orders', Kind: 'depends_on', Provenance: 'cluster-inventory', Confidence: 'observed' },
      { TenantID: 'default', From: 'ta-wl-checkout', To: 'ta-repo-synapse', Kind: 'built_from', Provenance: 'ci', Confidence: 'observed' },
    ]),
  ),
  http.post('/api/v1/assets/edges', () => new HttpResponse(null, { status: 204 })),
  http.get('/api/v1/assets/:id', ({ params }) => {
    const a = BUSINESS_ASSETS.find(x => x.ID === params.id) ?? BUSINESS_ASSETS[0]
    return HttpResponse.json({ ...a, type: 'host', tags: ['production'], finding_count: 12, last_scanned: HOUR_AGO, engagements: ENGAGEMENTS.slice(0, 2) })
  }),
  http.get('/api/v1/appsec/assets', ({ request }) => {
    const url = new URL(request.url)
    const limit = Number(url.searchParams.get('limit')) || 5
    const offset = Number(url.searchParams.get('offset')) || 0
    const q = url.searchParams.get('q')?.toLowerCase().trim()
    const type = url.searchParams.get('type')
    const criticality = url.searchParams.get('criticality')
    const lifecycle = url.searchParams.get('lifecycle')

    let items = [...BUSINESS_ASSETS]
    if (q) {
      items = items.filter(a => a.Name.toLowerCase().includes(q) || a.Key.toLowerCase().includes(q) || a.Owner.toLowerCase().includes(q))
    }
    if (type && type !== 'all') {
      items = items.filter(a => a.Type === type)
    }
    if (criticality && criticality !== 'all') {
      items = items.filter(a => a.Criticality === criticality)
    }
    if (lifecycle && lifecycle !== 'all') {
      items = items.filter(a => a.Lifecycle === lifecycle)
    }

    const total = items.length
    const paged = items.slice(offset, offset + limit)
    return HttpResponse.json({ items: paged, total, limit, offset })
  }),
  http.get('/api/v1/appsec/assets/:key/projects', () => HttpResponse.json([
    { ComponentID: 'proj-001', Role: 'primary', Provenance: 'engagement:eng-001' },
    { ComponentID: 'proj-002', Role: 'supporting', Provenance: 'manual' },
  ])),
  http.get('/api/v1/appsec/assets/:key/technical-assets', () => HttpResponse.json([
    { ID: 'ta-001', Kind: 'repository', Key: 'github.com/KKloudTarus/synapse-ce', Name: 'synapse-ce repo', Attributes: { language: 'Go', stars: 42 } },
    { ID: 'ta-002', Kind: 'container', Key: 'synapse-api:latest', Name: 'synapse-api container', Attributes: { registry: 'ECR', size_mb: 180 } },
    { ID: 'ta-003', Kind: 'endpoint', Key: 'api.synapse.internal', Name: 'API endpoint', Attributes: { protocol: 'HTTPS', port: 443 } },
  ])),
  http.get('/api/v1/appsec/assets/:key/engagements', () => HttpResponse.json(ENGAGEMENTS.slice(0, 3))),
  http.get('/api/v1/appsec/assets/:key/findings', () => HttpResponse.json(
    FINDINGS.slice(0, 8).map((f, i) => ({
      finding: f,
      external: i % 3 === 0,
      can_self_promote: false,
      suppressed_by_tool: false,
      provenance: { ToolName: 'synapse-sast', ToolVersion: '1.4.2', RuleID: (f as any).RuleID ?? `rule-${i}`, SourceDigest: 'sha256:abc123', IngestedBy: 'scanner', IngestedAt: HOUR_AGO },
      reachability: { state: ['reachable', 'unreachable', 'unknown'][i % 3], tier: `tier-${i % 3}`, confidence: 70 + i * 3, path: [], status: '', source: 'callgraph', history: [] },
      engagement_id: ENGAGEMENTS[i % 3]?.id ?? 'eng-001',
      engagement_name: ENGAGEMENTS[i % 3]?.name ?? 'synapse-ce-audit',
    }))
  )),
  http.get('/api/v1/appsec/assets/:key/coverage', () => HttpResponse.json({
    rows: [
      { kind: 'sca', component_id: 'proj-001', name: 'SCA Scan', verdict: 'covered', engagement_id: 'eng-001', last_assessed: HOUR_AGO, freshness_target_days: 30 },
      { kind: 'sast', component_id: 'proj-001', name: 'SAST Scan', verdict: 'covered', engagement_id: 'eng-001', last_assessed: DAY_AGO, freshness_target_days: 30 },
      { kind: 'dast', component_id: 'ta-003', name: 'DAST Scan', verdict: 'stale', engagement_id: 'eng-003', last_assessed: MONTH_AGO, freshness_target_days: 14 },
      { kind: 'pentest', component_id: 'ta-001', name: 'Manual Pentest', verdict: 'uncovered', engagement_id: '', last_assessed: null, freshness_target_days: 90 },
    ],
    counts: { covered: 2, stale: 1, uncovered: 1 },
    freshness_target_days: 30,
  })),
  http.get('/api/v1/appsec/assets/:key/posture', () => HttpResponse.json({
    rating: 'attention',
    explanation: '2 high-severity findings open, DAST coverage stale',
    finding_counts: { critical: 1, high: 3, medium: 5, low: 2 },
    coverage_counts: { covered: 2, stale: 1, uncovered: 1 },
  })),
  http.get('/api/v1/appsec/assets/:key/history', () => HttpResponse.json([
    { engagement_id: 'eng-001', name: 'synapse-ce-audit', status: 'active', authorized_from: MONTH_AGO, authorized_to: null, scope_count: 1, finding_count: 45, retest_count: 2, updated_at: HOUR_AGO },
    { engagement_id: 'eng-003', name: 'api-pentest-q3', status: 'active', authorized_from: WEEK_AGO, authorized_to: new Date(Date.now() + 30 * 86400_000).toISOString(), scope_count: 2, finding_count: 12, retest_count: 0, updated_at: DAY_AGO },
  ])),
  http.get('/api/v1/appsec/assets/:key', ({ params }) => {
    const a = BUSINESS_ASSETS.find(x => x.Key === params.key || x.ID === params.key) ?? BUSINESS_ASSETS[0]
    return HttpResponse.json(a)
  }),

  // --- Vulnerability Intelligence ---
  http.get('/api/v1/vulnerability/overview', () => HttpResponse.json({
    enabled_sources: 4, stale_or_failed_sources: 1, last_successful_sync: HOUR_AGO,
    changed_advisories_24_hours: 12, oldest_unevaluated_revision: null,
    open_high_critical_exposure: 7, pending_risk_actions: 3, queue_depth: 0, dead_letters: 0,
  })),
  http.get('/api/v1/vulnerability/advisories', () => HttpResponse.json({ items: VULN_INTEL.advisories, next: '' })),
  http.get('/api/v1/vulnerability/advisories/:id', ({ params }) => {
    const a = VULN_INTEL.advisories.find(x => x.canonical.Advisory.ID === params.id) ?? VULN_INTEL.advisories[0]
    return HttpResponse.json(a)
  }),
  http.get('/api/v1/vulnerability/advisories/:id/revisions', ({ params }) => {
    const a = VULN_INTEL.advisories.find(x => x.canonical.Advisory.ID === params.id) ?? VULN_INTEL.advisories[0]
    return HttpResponse.json({
      items: Array.from({ length: a.revision }, (_, i) => ({
        ...a,
        revision: a.revision - i,
        changed_fields: i === 0 ? ['severity', 'affected'] : ['affected'],
        changed_at: new Date(Date.now() - (i + 1) * 3 * 86400_000).toISOString(),
        sync_run_ids: [`run-rev-${a.revision - i}`],
      })),
      next: 0,
    })
  }),
  http.get('/api/v1/vulnerability/occurrences', ({ request }) => {
    const url = new URL(request.url)
    const advisoryId = url.searchParams.get('advisory_id') ?? ''
    const idx = VULN_INTEL.advisories.findIndex(x => x.canonical.Advisory.ID === advisoryId)
    const count = Math.max(1, (idx >= 0 ? VULN_INTEL.advisories[idx].active_affected_count : 2))
    return HttpResponse.json({
      items: Array.from({ length: count }, (_, i) => ({
        ID: `occ-${advisoryId}-${i + 1}`,
        EngagementID: ENGAGEMENTS[i % ENGAGEMENTS.length].id,
        AdvisoryID: advisoryId,
        AdvisoryRevision: 1,
        ComponentID: `comp-${i + 1}`,
        ComponentFingerprint: `sha256:${String(i).repeat(8)}`,
        Ecosystem: ['npm', 'go', 'pypi', 'maven', 'cargo'][i % 5],
        Package: ['express', 'golang.org/x/net', 'requests', 'log4j-core', 'serde'][i % 5],
        ComponentVersion: `${1 + i}.${i * 2}.${i}`,
        ComponentCPE: '',
        FixedVersion: `${2 + i}.0.0`,
        MatchMethod: ['exact', 'semver', 'purl'][i % 3],
        Confidence: ['confirmed', 'likely', 'confirmed'][i % 3],
        Scope: ['direct', 'transitive', 'direct'][i % 3],
        Reachability: ['reachable', 'unreachable', 'unknown'][i % 3],
        State: ['detected', 'detected', 'no_longer_detected'][i % 3],
        FirstDetectedAt: new Date(Date.now() - (10 + i) * 86400_000).toISOString(),
        LastDetectedAt: new Date(Date.now() - i * 86400_000).toISOString(),
        LastEvaluatedAt: HOUR_AGO,
        UpdatedAt: HOUR_AGO,
      })),
    })
  }),
  http.get('/api/v1/vulnerability/occurrences/:id/assessments', () => HttpResponse.json({
    items: [
      { ID: 'assess-001', OccurrenceID: '', AdvisoryRevision: 1, Severity: 'critical', CVSSScore: 9.8, KEV: true, EPSS: 0.92, Scope: 'direct', Reachability: 'reachable', Impact: 'Remote code execution', FixedVersion: '2.0.0', OccurrenceState: 'detected', RiskScore: 95, Priority: 1, ReasonCodes: ['kev', 'exploit_public', 'reachable'], AssessedAt: HOUR_AGO },
      { ID: 'assess-002', OccurrenceID: '', AdvisoryRevision: 1, Severity: 'high', CVSSScore: 8.6, KEV: false, EPSS: 0.45, Scope: 'direct', Reachability: 'reachable', Impact: 'Authentication bypass', FixedVersion: '1.5.0', OccurrenceState: 'detected', RiskScore: 72, Priority: 2, ReasonCodes: ['reachable', 'direct_dep'], AssessedAt: DAY_AGO },
    ],
  })),
  http.get('/api/v1/vulnerability/occurrences/:id/transitions', () => HttpResponse.json({
    items: [
      { ID: 'trans-001', OccurrenceID: '', FromState: '', ToState: 'detected', Reason: 'Initial detection during scan', Actor: 'scanner', CreatedAt: new Date(Date.now() - 10 * 86400_000).toISOString() },
      { ID: 'trans-002', OccurrenceID: '', FromState: 'detected', ToState: 'detected', Reason: 'Re-confirmed in latest scan', Actor: 'scanner', CreatedAt: DAY_AGO },
    ],
  })),
  http.get('/api/v1/vulnerability/actions', () => HttpResponse.json({
    items: [
      { id: 'action-001', advisoryId: 'GHSA-abcd-1000', occurrenceId: 'occ-GHSA-abcd-1000-1', kind: 'patch', status: 'open', priority: 1, title: 'Upgrade express to >=2.0.0', assignee: 'alice', createdAt: DAY_AGO, updatedAt: HOUR_AGO },
      { id: 'action-002', advisoryId: 'GHSA-abcd-1000', occurrenceId: 'occ-GHSA-abcd-1000-2', kind: 'mitigate', status: 'open', priority: 2, title: 'Apply WAF rule for serialization endpoint', assignee: '', createdAt: DAY_AGO, updatedAt: DAY_AGO },
      { id: 'action-003', advisoryId: 'GHSA-bcde-1001', occurrenceId: 'occ-GHSA-bcde-1001-1', kind: 'accept_risk', status: 'resolved', priority: 3, title: 'Accept risk: internal-only service', assignee: 'bob', createdAt: WEEK_AGO, updatedAt: DAY_AGO },
    ],
  })),
  http.get('/api/v1/vulnerability/sources', () => HttpResponse.json([
    { id: 'src-001', key: 'osv-github', name: 'OSV (GitHub)', adapter_type: 'osv', endpoint: 'https://api.osv.dev/v1', enabled: true, archived: false, cadence_seconds: 3600, stale_after_seconds: 86400, sync_mode: 'incremental', adapter_config: {}, credential_configured: false, version: 3, created_at: MONTH_AGO, updated_at: HOUR_AGO, health: { state: 'healthy', stale: false, last_successful_at: HOUR_AGO, fresh_until: new Date(Date.now() + 82800_000).toISOString(), latest_run: { id: 'run-101', source_id: 'src-001', mode: 'incremental', state: 'succeeded', started_at: new Date(Date.now() - 1800_000).toISOString(), finished_at: HOUR_AGO, duration_seconds: 45, advisories_created: 3, advisories_updated: 12, advisories_withdrawn: 0, error: '' } } },
    { id: 'src-002', key: 'nvd-nist', name: 'NVD (NIST)', adapter_type: 'nvd', endpoint: 'https://services.nvd.nist.gov/rest/json/cves/2.0', enabled: true, archived: false, cadence_seconds: 7200, stale_after_seconds: 172800, sync_mode: 'incremental', adapter_config: {}, credential_configured: true, version: 5, created_at: MONTH_AGO, updated_at: DAY_AGO, health: { state: 'healthy', stale: false, last_successful_at: DAY_AGO, fresh_until: new Date(Date.now() + 86400_000).toISOString(), latest_run: { id: 'run-102', source_id: 'src-002', mode: 'incremental', state: 'succeeded', started_at: new Date(Date.now() - 86400_000 - 300_000).toISOString(), finished_at: DAY_AGO, duration_seconds: 120, advisories_created: 28, advisories_updated: 45, advisories_withdrawn: 2, error: '' } } },
    { id: 'src-003', key: 'cisa-kev', name: 'CISA KEV', adapter_type: 'cisa_kev', endpoint: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', enabled: true, archived: false, cadence_seconds: 3600, stale_after_seconds: 86400, sync_mode: 'full', adapter_config: {}, credential_configured: false, version: 2, created_at: MONTH_AGO, updated_at: HOUR_AGO, health: { state: 'healthy', stale: false, last_successful_at: HOUR_AGO, fresh_until: new Date(Date.now() + 82800_000).toISOString(), latest_run: { id: 'run-103', source_id: 'src-003', mode: 'full', state: 'succeeded', started_at: new Date(Date.now() - 2400_000).toISOString(), finished_at: HOUR_AGO, duration_seconds: 18, advisories_created: 0, advisories_updated: 5, advisories_withdrawn: 0, error: '' } } },
    { id: 'src-004', key: 'first-epss', name: 'FIRST EPSS', adapter_type: 'first_epss', endpoint: 'https://epss.cyentia.com/epss_scores-current.csv.gz', enabled: true, archived: false, cadence_seconds: 86400, stale_after_seconds: 259200, sync_mode: 'full', adapter_config: {}, credential_configured: false, version: 1, created_at: MONTH_AGO, updated_at: new Date(Date.now() - 4 * 86400_000).toISOString(), health: { state: 'stale', stale: true, last_successful_at: new Date(Date.now() - 4 * 86400_000).toISOString(), fresh_until: new Date(Date.now() - 86400_000).toISOString(), latest_run: { id: 'run-104', source_id: 'src-004', mode: 'full', state: 'failed', started_at: new Date(Date.now() - 2 * 86400_000).toISOString(), finished_at: new Date(Date.now() - 2 * 86400_000 + 30_000).toISOString(), duration_seconds: 30, advisories_created: 0, advisories_updated: 0, advisories_withdrawn: 0, error: 'connection timeout: epss.cyentia.com' } } },
  ])),
  http.get('/api/v1/vulnerability/sources/types', () => HttpResponse.json([
    { type: 'osv', implemented: true, supports_test: true, supports_credentials: false },
    { type: 'nvd', implemented: true, supports_test: true, supports_credentials: true },
    { type: 'cisa_kev', implemented: true, supports_test: true, supports_credentials: false },
    { type: 'first_epss', implemented: true, supports_test: false, supports_credentials: false },
    { type: 'csaf', implemented: true, supports_test: true, supports_credentials: true },
    { type: 'public_exploit', implemented: true, supports_test: false, supports_credentials: false },
    { type: 'vulncheck_kev', implemented: true, supports_test: true, supports_credentials: true },
  ])),
  http.get('/api/v1/vulnerability/sync-runs', () => HttpResponse.json({ items: [
    {
      id: 'run-001', source_id: 'src-001', adapter_type: 'osv', mode: 'incremental', trigger: 'scheduled', actor: 'system:scheduler', durable_job_id: 'job-901',
      attempts: 1, dead_lettered: false,
      affected_revisions: [{ advisory_id: 'GHSA-abcd-1000', revision: 3, changed_at: HOUR_AGO }],
      affected_revisions_truncated: false, checkpoint: { cursor: '2026-08-23T12:00:00Z', page: 4 },
      counts: { processed: 45, inserted: 3, updated: 8, unchanged: 34, skipped: 0, quarantined: 0 },
      error_samples: [], state: 'succeeded',
      created_at: new Date(Date.now() - 1800_000).toISOString(),
      started_at: new Date(Date.now() - 1795_000).toISOString(),
      finished_at: new Date(Date.now() - 1750_000).toISOString(),
    },
    {
      id: 'run-002', source_id: 'src-002', adapter_type: 'nvd', mode: 'incremental', trigger: 'scheduled', actor: 'system:scheduler', durable_job_id: 'job-902',
      attempts: 1, dead_lettered: false,
      affected_revisions: [{ advisory_id: 'CVE-2026-1234', revision: 2, changed_at: new Date(Date.now() - 3600_000 * 2).toISOString() }],
      affected_revisions_truncated: false, checkpoint: { last_mod_start: '2026-08-22T00:00:00Z', offset: 120 },
      counts: { processed: 120, inserted: 5, updated: 15, unchanged: 100, skipped: 0, quarantined: 0 },
      error_samples: [], state: 'succeeded',
      created_at: new Date(Date.now() - 3600_000 * 2).toISOString(),
      started_at: new Date(Date.now() - 3600_000 * 2 + 5_000).toISOString(),
      finished_at: new Date(Date.now() - 3600_000 * 2 + 125_000).toISOString(),
    },
    {
      id: 'run-003', source_id: 'src-003', adapter_type: 'cisa_kev', mode: 'full', trigger: 'manual', actor: 'admin', durable_job_id: 'job-903',
      attempts: 1, dead_lettered: false,
      affected_revisions: [{ advisory_id: 'CVE-2026-1234', revision: 1, changed_at: new Date(Date.now() - 3600_000 * 4).toISOString() }],
      affected_revisions_truncated: false, checkpoint: { total_records: 1145 },
      counts: { processed: 1145, inserted: 2, updated: 0, unchanged: 1143, skipped: 0, quarantined: 0 },
      error_samples: [], state: 'succeeded',
      created_at: new Date(Date.now() - 3600_000 * 4).toISOString(),
      started_at: new Date(Date.now() - 3600_000 * 4 + 2_000).toISOString(),
      finished_at: new Date(Date.now() - 3600_000 * 4 + 20_000).toISOString(),
    },
    {
      id: 'run-004', source_id: 'src-004', adapter_type: 'first_epss', mode: 'full', trigger: 'scheduled', actor: 'system:scheduler', durable_job_id: 'job-904',
      attempts: 3, dead_lettered: true,
      affected_revisions: [],
      affected_revisions_truncated: false, checkpoint: { chunk: 1, line: 0 },
      counts: { processed: 0, inserted: 0, updated: 0, unchanged: 0, skipped: 0, quarantined: 0 },
      error_samples: ['connection timeout: epss.cyentia.com:443 after 30s'], state: 'failed',
      created_at: new Date(Date.now() - 3600_000 * 8).toISOString(),
      started_at: new Date(Date.now() - 3600_000 * 8 + 3_000).toISOString(),
      finished_at: new Date(Date.now() - 3600_000 * 8 + 93_000).toISOString(),
    },
    {
      id: 'run-005', source_id: 'src-001', adapter_type: 'osv', mode: 'incremental', trigger: 'manual', actor: 'alice', durable_job_id: 'job-905',
      attempts: 1, dead_lettered: false,
      affected_revisions: [{ advisory_id: 'GHSA-bcde-1001', revision: 2, changed_at: new Date(Date.now() - 3600_000 * 12).toISOString() }],
      affected_revisions_truncated: false, checkpoint: { cursor: '2026-08-22T18:00:00Z', page: 2 },
      counts: { processed: 62, inserted: 1, updated: 4, unchanged: 57, skipped: 0, quarantined: 0 },
      error_samples: [], state: 'succeeded',
      created_at: new Date(Date.now() - 3600_000 * 12).toISOString(),
      started_at: new Date(Date.now() - 3600_000 * 12 + 1_000).toISOString(),
      finished_at: new Date(Date.now() - 3600_000 * 12 + 36_000).toISOString(),
    },
    {
      id: 'run-006', source_id: 'src-002', adapter_type: 'nvd', mode: 'full', trigger: 'manual', actor: 'admin', durable_job_id: 'job-906',
      attempts: 1, dead_lettered: false,
      affected_revisions: [{ advisory_id: 'CVE-2026-9999', revision: 1, changed_at: new Date(Date.now() - 86400_000).toISOString() }],
      affected_revisions_truncated: false, checkpoint: { start_index: 2000, total: 250000 },
      counts: { processed: 2500, inserted: 12, updated: 88, unchanged: 2400, skipped: 0, quarantined: 0 },
      error_samples: [], state: 'succeeded',
      created_at: new Date(Date.now() - 86400_000).toISOString(),
      started_at: new Date(Date.now() - 86400_000 + 4_000).toISOString(),
      finished_at: new Date(Date.now() - 86400_000 + 244_000).toISOString(),
    },
    {
      id: 'run-007', source_id: 'src-001', adapter_type: 'osv', mode: 'incremental', trigger: 'scheduled', actor: 'system:scheduler', durable_job_id: 'job-907',
      attempts: 1, dead_lettered: false,
      affected_revisions: [],
      affected_revisions_truncated: false, checkpoint: { cursor: '2026-08-21T06:00:00Z', page: 1 },
      counts: { processed: 20, inserted: 0, updated: 1, unchanged: 19, skipped: 0, quarantined: 0 },
      error_samples: [], state: 'succeeded',
      created_at: new Date(Date.now() - 86400_000 * 2).toISOString(),
      started_at: new Date(Date.now() - 86400_000 * 2 + 1_000).toISOString(),
      finished_at: new Date(Date.now() - 86400_000 * 2 + 15_000).toISOString(),
    },
    {
      id: 'run-008', source_id: 'src-003', adapter_type: 'cisa_kev', mode: 'full', trigger: 'scheduled', actor: 'system:scheduler', durable_job_id: 'job-908',
      attempts: 1, dead_lettered: false,
      affected_revisions: [],
      affected_revisions_truncated: false, checkpoint: { total_records: 1140 },
      counts: { processed: 1140, inserted: 0, updated: 0, unchanged: 1140, skipped: 0, quarantined: 0 },
      error_samples: [], state: 'succeeded',
      created_at: new Date(Date.now() - 86400_000 * 3).toISOString(),
      started_at: new Date(Date.now() - 86400_000 * 3 + 2_000).toISOString(),
      finished_at: new Date(Date.now() - 86400_000 * 3 + 19_000).toISOString(),
    },
    {
      id: 'run-009', source_id: 'src-002', adapter_type: 'nvd', mode: 'incremental', trigger: 'scheduled', actor: 'system:scheduler', durable_job_id: 'job-909',
      attempts: 2, dead_lettered: false,
      affected_revisions: [{ advisory_id: 'CVE-2026-5555', revision: 1, changed_at: new Date(Date.now() - 86400_000 * 4).toISOString() }],
      affected_revisions_truncated: false, checkpoint: { offset: 40 },
      counts: { processed: 40, inserted: 1, updated: 3, unchanged: 36, skipped: 0, quarantined: 0 },
      error_samples: ['HTTP 429 Rate limited, backed off for 30s'], state: 'partial',
      created_at: new Date(Date.now() - 86400_000 * 4).toISOString(),
      started_at: new Date(Date.now() - 86400_000 * 4 + 5_000).toISOString(),
      finished_at: new Date(Date.now() - 86400_000 * 4 + 75_000).toISOString(),
    },
    {
      id: 'run-010', source_id: 'src-001', adapter_type: 'osv', mode: 'incremental', trigger: 'manual', actor: 'alice', durable_job_id: 'job-910',
      attempts: 1, dead_lettered: false,
      affected_revisions: [],
      affected_revisions_truncated: false, checkpoint: { cursor: '2026-08-19T00:00:00Z', page: 1 },
      counts: { processed: 15, inserted: 0, updated: 0, unchanged: 15, skipped: 0, quarantined: 0 },
      error_samples: [], state: 'succeeded',
      created_at: new Date(Date.now() - 86400_000 * 5).toISOString(),
      started_at: new Date(Date.now() - 86400_000 * 5 + 1_000).toISOString(),
      finished_at: new Date(Date.now() - 86400_000 * 5 + 12_000).toISOString(),
    },
  ], next: '' })),

  // --- Fleet ---
  http.get('/api/v1/fleet/privacy-policies/active', () => HttpResponse.json({ assignment: PRIVACY_ACTIVE })),
  http.get('/api/v1/fleet/privacy-policies', () => HttpResponse.json({ assignments: PRIVACY_HISTORY })),
  http.post('/api/v1/fleet/privacy-policies', async ({ request }) => {
    const body = (await request.json().catch(() => ({}))) as { policy?: unknown }
    return HttpResponse.json({ assignment: { ...PRIVACY_ACTIVE, digest: 'sha256:newadmitted01', policy: body?.policy ?? PRIVACY_ACTIVE.policy }, created: true }, { status: 201 })
  }),
  http.post('/api/v1/fleet/privacy-policies/activate', async ({ request }) => {
    const body = (await request.json().catch(() => ({}))) as { digest?: string }
    return HttpResponse.json({ assignment: { ...PRIVACY_ACTIVE, digest: body?.digest ?? PRIVACY_ACTIVE.digest } })
  }),
  http.get('/api/v1/fleet/coverage/summary', () => HttpResponse.json({
    agents_by_state: { healthy: 4, stale: 1, revoked: 0 },
    rows_by_verdict: { covered: 4, stale: 1, partial: 1, agent_missing: 1 },
    oldest_per_capability: { 'scan.host': new Date(Date.now() - 3 * 86400_000).toISOString(), 'detect.runtime': DAY_AGO, 'scan.container': HOUR_AGO },
    assets_without_agent: 1,
  })),
  http.get('/api/v1/fleet/agents', () => HttpResponse.json(FLEET_AGENTS)),
  http.get('/api/v1/fleet/agents/:id', ({ params }) => {
    const agent = FLEET_AGENTS.find(a => a.id === params.id) ?? FLEET_AGENTS[0]
    return HttpResponse.json({ agent, recent_work: [{ id: 'wo-1', capability: 'scan.host', asset_id: 'ba-001', state: 'succeeded', updated_at: HOUR_AGO }, { id: 'wo-2', capability: 'detect.runtime', asset_id: 'ba-001', state: 'running', updated_at: NOW }] })
  }),
  http.get('/api/v1/fleet/coverage', () => HttpResponse.json(FLEET_COVERAGE)),
  http.get('/api/v1/fleet/incidents', ({ request }) => {
    const state = new URL(request.url).searchParams.get('state')
    const incidents = FLEET_INCIDENTS.filter((i) => !state || i.State === state)
    return HttpResponse.json({ incidents, truncated: false })
  }),
  // The detail read is registered in router.go but absent from api/openapi.yaml, where it sits on
  // the coverage debt list, so the generated fallback cannot shape it. Written by hand from the
  // same fixture the list serves, so a row and the screen it opens agree.
  http.get('/api/v1/fleet/incidents/:id', ({ params }) => {
    const incident = FLEET_INCIDENTS.find((i) => i.ID === params.id) ?? FLEET_INCIDENTS[0]
    return HttpResponse.json(incident)
  }),

  // --- Code Quality Projects ---
  http.get('/api/v1/projects', () => HttpResponse.json(PROJECTS)),
  http.get('/api/v1/projects/:key', ({ params }) => {
    const p = PROJECTS.find(pr => pr.key === params.key) ?? PROJECTS[0]
    return HttpResponse.json(p)
  }),
  http.get('/api/v1/projects/:key/overview', ({ params, request }) => {
    const p = PROJECTS.find(pr => pr.key === params.key) ?? PROJECTS[0]
    const analysis = p.latest_analysis
    // A non-default branch (a feature or PR branch) is given a distinct, deterministic profile so the branch
    // comparison view shows a real difference in dev: lower coverage, a worse maintainability grade, and a
    // failed gate.
    const branch = new URL(request.url).searchParams.get('branch') ?? ''
    const onFeature = branch !== '' && branch !== 'main'
    const gatePassed = onFeature ? false : analysis.gate.passed
    const worseGrade = (g: string) => (onFeature ? (g === 'A' ? 'C' : g === 'B' ? 'D' : g) : g)
    return HttpResponse.json({
      state: 'analyzed',
      project: { key: p.key, name: p.name },
      latest_analysis: {
        id: analysis.id,
        created_at: analysis.created_at,
        source_ref: onFeature ? `refs/heads/${branch}` : 'refs/heads/main',
        source_commit: analysis.source_commit,
        new_code: { first_analysis: false, has_baseline: true, baseline_analysis_id: 'an-000' },
      },
      gate: {
        status: gatePassed ? 'passed' : 'failed',
        key: 'default',
        name: 'Synapse Way',
        source: 'managed',
        failed_conditions: gatePassed ? [] : [{ metric: 'new_critical', operator: '<=', threshold: 0, actual: 2 }],
      },
      issue_summary: {
        new_code_total: { availability: 'available', value: analysis.new_code?.counts?.total ?? 5, unavailable_reason: null },
        accepted_overall_total: { availability: 'available', value: analysis.issues.total, unavailable_reason: null },
      },
      lenses: {
        overall: {
          security: { availability: 'available', grade: analysis.rating.security, unavailable_reason: null },
          reliability: { availability: 'available', grade: analysis.rating.reliability, unavailable_reason: null },
          maintainability: { availability: 'available', grade: worseGrade(analysis.rating.maintainability), unavailable_reason: null },
          security_hotspots_reviewed: { availability: 'available', value: 50, unavailable_reason: null },
          coverage: { availability: 'available', value: onFeature ? 64.1 : 72.4, unavailable_reason: null },
          duplications: { availability: 'available', value: onFeature ? 4.7 : 3.2, unavailable_reason: null },
        },
        new_code: {
          security: { availability: 'available', grade: 'B', unavailable_reason: null },
          reliability: { availability: 'available', grade: 'A', unavailable_reason: null },
          maintainability: { availability: 'available', grade: 'B', unavailable_reason: null },
          security_hotspots_reviewed: { availability: 'available', value: 100, unavailable_reason: null },
          coverage: { availability: 'available', value: 68.1, unavailable_reason: null },
          duplications: { availability: 'available', value: 1.5, unavailable_reason: null },
        },
      },
    })
  }),
  http.get('/api/v1/projects/:key/branches', () => HttpResponse.json({ branches: [
    { name: 'main', kind: 'long_lived' },
    { name: 'develop', kind: 'long_lived' },
    { name: 'feature/multi-branch', kind: 'short_lived' },
  ] })),
  http.get('/api/v1/projects/:key/analyses', () => HttpResponse.json({
    items: [{
      id: 'an-pr-42',
      created_at: new Date(Date.now() - 86400_000).toISOString(),
      source_ref: 'refs/heads/feature/multi-branch',
      source_commit: 'pr42abc',
      origin: 'ci',
      ci: { provider: 'github-actions', run_url: 'https://github.com/acme/app/actions/runs/42', run_id: '42', branch: 'feature/multi-branch', actor: 'octocat', pull_request: '42', target_branch: 'main' },
      gate: { passed: false, results: [{ metric: 'new_critical_issues', condition: '= 0', actual: 1, passed: false }] },
      gate_info: { key: 'default', name: 'Synapse Way', source: 'managed' },
      issues: { total: 41, by_severity: { critical: 1, high: 7, medium: 18, low: 15 } },
      new_code: { counts: { total: 3, critical: 1, high: 1, medium: 1, low: 0 }, period: 'previous_version' },
      rating: { security: 'A', reliability: 'A', maintainability: 'C' },
      measures: { lines: 48000, ncloc: 38000, coverage: 64.1, duplicated_lines_density: 4.7 },
    }, ...Array.from({ length: 8 }, (_, i) => ({
      id: `an-${String(8 - i).padStart(3, '0')}`,
      created_at: new Date(Date.now() - i * 3 * 86400_000).toISOString(),
      source_ref: 'refs/heads/main',
      source_commit: `${String.fromCharCode(97 + i)}1b2c3${i}`,
      gate: { passed: i > 2, results: i <= 2 ? [{ metric: 'new_critical_issues', condition: '= 0', actual: 2 - i, passed: i > 2 }] : [] },
      gate_info: { key: 'default', name: 'Synapse Way', source: 'managed' },
      issues: { total: 47 - i * 4, by_severity: { critical: Math.max(0, 2 - i), high: 8 - i, medium: 19 - i, low: 18 - i * 2 } },
      new_code: { counts: { total: Math.max(0, 5 - i), critical: Math.max(0, 1 - i), high: Math.max(0, 2 - i), medium: 2, low: 0 }, period: 'previous_version' },
      rating: { security: i < 2 ? 'B' : 'A', reliability: 'A', maintainability: i < 3 ? 'C' : 'B' },
      measures: { lines: 48520 - i * 500, ncloc: 38200 - i * 400, coverage: 72.4 + i * 1.2, duplicated_lines_density: 3.2 - i * 0.3 },
    }))],
    next: null,
  })),
  http.get('/api/v1/projects/:key/analysis', ({ params }) => {
    const p = PROJECTS.find(pr => pr.key === params.key) ?? PROJECTS[0]
    const a = p.latest_analysis
    return HttpResponse.json({
      analysis: {
        id: a.id,
        created_at: a.created_at,
        source_ref: 'refs/heads/main',
        source_commit: a.source_commit,
        gate: { passed: a.gate.passed, results: a.gate.results.map((r: any) => ({ metric: r.metric, op: r.condition?.includes('=') ? '<=' : '>=', threshold: 0, actual: parseInt(r.actual) || 0, passed: r.passed })) },
        gate_info: a.gate_info,
        issues: a.issues,
        new_code: { previous_id: 'an-000', counts: a.new_code?.counts ?? { total: 0 }, rating: { security: 'B', reliability: 'A', maintainability: 'B' } },
        measures: { lines: 48520, ncloc: 38200, coverage: 72.4, duplicated_lines_density: 3.2 },
        coverage: { covered_lines: 27650, total_lines: 38200 },
        duplication: { duplicated_lines: 1550, total_lines: 48520, files: 5 },
        rating: { ...a.rating, lines_of_code: 38200, tech_debt_minutes: 2840 },
      },
      result: {
        target: 'https://github.com/KKloudTarus/synapse-ce.git',
        scan_mode: 'full',
        languages: [{ Name: 'Go', Percent: 58 }, { Name: 'TypeScript', Percent: 24 }, { Name: 'JavaScript', Percent: 12 }, { Name: 'Other', Percent: 6 }],
        sbom: { Components: [] },
        code_quality: { available: true, files_analyzed: 312, rules_evaluated: 142, issues_found: a.issues.total },
      },
    })
  }),
  // 404 means "no analysis running", which the client maps to null and the screen renders as an
  // empty state. The playground answers a finished run instead, so the panel shows a result. Terminal
  // status only: a running job leaves the page polling forever.
  http.get('/api/v1/projects/:key/dependency-graph', ({ params }) => HttpResponse.json(demoDependencies(PROJECTS.find(p => p.key === params.key)?.latest_analysis.id ?? 'an-001'))),
  http.get('/api/v1/projects/:key/dependency-graph/export', ({ params, request }) => {
    const graph = demoDependencies(PROJECTS.find(p => p.key === params.key)?.latest_analysis.id ?? 'an-001')
    const root = new URL(request.url).searchParams.get('root')
    const ids = root ? new Set([root, ...graph.edges.filter(e => e.from === root).map(e => e.to)]) : null
    const nodes = graph.nodes.filter(n => !ids || ids.has(n.id))
    return HttpResponse.json({ bomFormat: 'CycloneDX', specVersion: '1.5', version: 1, metadata: { properties: [{ name: 'synapse:simulation', value: 'true' }] }, components: nodes.map(n => ({ type: 'library', 'bom-ref': n.id, name: n.name, version: n.version, purl: n.purl })), dependencies: nodes.map(n => ({ ref: n.id, dependsOn: graph.edges.filter(e => e.from === n.id).map(e => e.to) })) })
  }),
  http.get('/api/v1/projects/:key/analysis-status', ({ params }) =>
    import.meta.env.VITE_PLAYGROUND === '1'
      ? HttpResponse.json({
          id: 'an-001',
          engagement_id: 'eng-001',
          target: `project:${params.key}`,
          kind: 'git',
          status: 'succeeded',
          stage: 'done',
          progress: 100,
          started_at: HOUR_AGO,
          finished_at: NOW,
          error: '',
          debug_events: [],
        })
      : new HttpResponse(null, { status: 404 }),
  ),
  http.get('/api/v1/projects/:key/measures', ({ params, request }) => {
    const p = PROJECTS.find(pr => pr.key === params.key) ?? PROJECTS[0]
    const url = new URL(request.url)
    const path = url.searchParams.get('path') ?? ''
    const av = (value: number) => ({ availability: 'available', value, unavailable_reason: null })
    const ag = (grade: string) => ({ availability: 'available', grade, unavailable_reason: null })
    const makeNode = (path: string, name: string, kind: string, files: number, ncloc: number, fns: number, cyclo: number, cog: number, cov: number, dupLines: number) => ({
      path, name, kind, language: 'go',
      size: { files: av(files), ncloc: av(ncloc), comment_lines: av(Math.round(ncloc * 0.12)), blank_lines: av(Math.round(ncloc * 0.15)), functions: av(fns), comment_density: av(12.4) },
      complexity: { cyclomatic: av(cyclo), cognitive: av(cog) },
      coupling: { afferent: av(Math.max(0, Math.floor(cyclo / 20))), efferent: av(Math.max(0, Math.floor(cog / 20))), instability: av(cyclo + cog > 0 ? cog / (cyclo + cog) : 0) },
      coverage: { covered_lines: av(Math.round(ncloc * cov / 100)), coverable_lines: av(ncloc), coverage: av(cov), new_code_coverage: av(Math.max(0, cov - 5)) },
      duplication: { duplicated_lines: av(dupLines), duplication_blocks: av(Math.max(1, Math.round(dupLines / 80))), duplication_density: av(+(dupLines / Math.max(1, ncloc) * 100).toFixed(1)) },
      issues: { by_type: { vulnerability: av(3), bug: av(2), code_smell: av(8) }, by_severity: { critical: av(1), high: av(3), medium: av(5), low: av(4) } },
      debt: { remediation_effort_minutes: av(cyclo * 2) },
      ratings: { security: ag('B'), reliability: ag('A'), maintainability: ag('C') },
    })
    const base = { state: 'analyzed' as const, project: { key: p.key, name: p.name }, analysis: { id: p.latest_analysis.id, created_at: p.latest_analysis.created_at, source_ref: 'refs/heads/main', source_commit: p.latest_analysis.source_commit }, included_domains: ['size', 'complexity', 'coupling', 'coverage', 'duplication', 'issues', 'debt', 'ratings'] }
    if (path) {
      // Drill-down: return files inside the directory
      const dirName = path.split('/').pop() ?? path
      const fileNames = ['main.go', 'handler.go', 'service.go', 'repository.go', 'types.go']
      return HttpResponse.json({ ...base, path, node: makeNode(path, dirName, 'directory', 5, 2400, 85, 180, 120, 74.0, 45), children: { items: fileNames.map((f, i) => makeNode(`${path}/${f}`, f, 'file', 1, 280 + i * 60, 12 + i * 3, 25 + i * 5, 18 + i * 3, 60 + i * 8, i * 3)), next_cursor: null } })
    }
    return HttpResponse.json({ ...base,
      path: '',
      node: makeNode('', p.name, 'project', 312, 38200, 1820, 2840, 1950, 72.4, 1550),
      children: { items: [
        makeNode('internal/handlers', 'handlers', 'directory', 45, 9800, 420, 820, 580, 68.5, 205),
        makeNode('internal/usecase', 'usecase', 'directory', 32, 6500, 310, 540, 380, 81.2, 98),
        makeNode('internal/adapter', 'adapter', 'directory', 28, 5400, 240, 380, 260, 76.0, 259),
        makeNode('internal/domain', 'domain', 'directory', 22, 3400, 180, 220, 150, 88.5, 27),
        makeNode('cmd', 'cmd', 'directory', 8, 950, 35, 45, 30, 42.0, 0),
      ], next_cursor: null },
    })
  }),
  http.get('/api/v1/projects/:key/hotspots', () => HttpResponse.json({
    items: Array.from({ length: 8 }, (_, i) => ({
      id: `hs-${String(i + 1).padStart(3, '0')}`,
      rule_key: RULES[i % RULES.length].key,
      rule_name: RULES[i % RULES.length].name,
      title: `Potential ${RULES[i % RULES.length].name.toLowerCase()} detected in this code block`,
      description: `Review this code for potential ${RULES[i % RULES.length].name.toLowerCase()} vulnerability. Ensure proper input validation and sanitization.`,
      severity: (['critical', 'high', 'medium', 'low'])[i % 4],
      finding_kind: 'security_hotspot',
      cwe: RULES[i % RULES.length].cwe,
      location: `internal/handlers/${['user', 'auth', 'scan', 'report', 'asset', 'finding', 'agent', 'rule'][i]}.go:${42 + i * 17}`,
      status: (['to_review', 'acknowledged', 'fixed', 'safe'])[i % 4],
      version: 1,
      first_seen_analysis_id: 'an-001',
      last_seen_analysis_id: 'an-001',
      first_seen_at: new Date(Date.now() - i * 86400_000).toISOString(),
      last_seen_at: new Date(Date.now() - i * 3600_000).toISOString(),
    })),
    next: null,
    facets: { statuses: { to_review: 4, acknowledged: 2, fixed: 1, safe: 1 }, rule_keys: {}, severities: { critical: 2, high: 2, medium: 2, low: 2 } },
    summary: { total: 8, reviewed: 4, reviewed_pct: 50, grade: 'C' },
  })),
  http.get('/api/v1/projects/:key/hotspots/:hotspotId', ({ params }) => {
    const id = params.hotspotId as string
    return HttpResponse.json({
      id,
      rule_key: 'go:S1000',
      rule_name: 'SQL injection',
      title: 'Potential SQL injection detected in query builder',
      description: 'This code constructs a SQL query using string concatenation with user input. Use parameterized queries or prepared statements to prevent SQL injection attacks.',
      severity: 'critical',
      finding_kind: 'security_hotspot',
      cwe: 'CWE-89',
      location: 'internal/handlers/user.go:42',
      status: 'to_review',
      version: 1,
      first_seen_analysis_id: 'an-001',
      last_seen_analysis_id: 'an-001',
      first_seen_at: new Date(Date.now() - 5 * 86400_000).toISOString(),
      last_seen_at: HOUR_AGO,
    })
  }),
  http.get('/api/v1/projects/:key/hotspots/:hotspotId/history', () => HttpResponse.json([
    { actor: 'scanner', status: 'to_review', rationale: 'Detected during initial analysis', version: 1, created_at: new Date(Date.now() - 5 * 86400_000).toISOString() },
  ])),
  http.post('/api/v1/projects/:key/hotspots/:hotspotId/transitions', async ({ request, params }) => {
    const body = await request.json() as { to: string; rationale: string; expected_version: number }
    return HttpResponse.json({
      hotspot: {
        id: params.hotspotId,
        rule_key: 'go:S1000',
        rule_name: 'SQL injection',
        title: 'Potential SQL injection detected in query builder',
        description: 'This code constructs a SQL query using string concatenation with user input.',
        severity: 'critical',
        finding_kind: 'security_hotspot',
        cwe: 'CWE-89',
        location: 'internal/handlers/user.go:42',
        status: body.to,
        version: body.expected_version + 1,
        first_seen_analysis_id: 'an-001',
        last_seen_analysis_id: 'an-001',
        first_seen_at: new Date(Date.now() - 5 * 86400_000).toISOString(),
        last_seen_at: HOUR_AGO,
      },
      event: { actor: 'admin', status: body.to, rationale: body.rationale, version: body.expected_version + 1, created_at: NOW },
    })
  }),
  // The issue inspector reads the review history next to the classification form. Without a mock
  // the request is bypassed to a dev server with no /api route, so every issue shows an error.
  http.get('/api/v1/projects/:key/issues/:id/history', ({ params }) => HttpResponse.json([
    {
      from: 'confirmed',
      to: 'accepted',
      actor: 'reviewer@example.test',
      rationale: `Accepted for ${params.id}: mitigated by the gateway allowlist, re-check next cycle.`,
      version: 2,
      created_at: new Date(Date.now() - 3 * 86400_000).toISOString(),
    },
    {
      from: 'open',
      to: 'confirmed',
      actor: 'analyst@example.test',
      rationale: 'Reproduced against the staging build.',
      version: 1,
      created_at: new Date(Date.now() - 6 * 86400_000).toISOString(),
    },
  ])),

  http.get('/api/v1/projects/:key/issues', () => HttpResponse.json({
    items: Array.from({ length: 12 }, (_, i) => {
      const file = `internal/${['handlers', 'usecase', 'adapter', 'domain'][i % 4]}/${['user', 'scan', 'report', 'finding'][i % 4]}.go`
      const line = 15 + i * 23
      return {
        id: `iss-${String(i + 1).padStart(3, '0')}`,
        rule_key: RULES[i % RULES.length].key,
        rule_name: RULES[i % RULES.length].name,
        type: (['vulnerability', 'bug', 'code_smell'])[i % 3],
        title: `${RULES[i % RULES.length].name} found in ${file.split('/').pop()}`,
        description: `This code may be vulnerable to ${RULES[i % RULES.length].name.toLowerCase()}. Review and apply proper mitigations.`,
        severity: (['critical', 'high', 'medium', 'low', 'info'])[i % 5],
        finding_kind: (['vulnerability', 'bug', 'code_smell'])[i % 3],
        cwe: RULES[i % RULES.length].cwe,
        language: i < 9 ? 'go' : 'typescript',
        file,
        location: `${file}:${line}`,
        status: (['open', 'confirmed', 'resolved', 'reopened', 'accepted'])[i % 5],
        version: 1,
        is_new: i < 5,
        first_seen_analysis_id: 'an-001',
        last_seen_analysis_id: 'an-001',
        first_seen_at: new Date(Date.now() - i * 2 * 86400_000).toISOString(),
        last_seen_at: new Date(Date.now() - i * 3600_000).toISOString(),
      }
    }),
    next: null,
    facets: { statuses: { open: 5, confirmed: 3, resolved: 2, reopened: 1, accepted: 1 }, types: { vulnerability: 4, bug: 4, code_smell: 4 }, severities: { critical: 3, high: 3, medium: 2, low: 2, info: 2 }, languages: { go: 9, typescript: 3 } },
    summary: { total: 12, open: 7, resolved: 2 },
  })),
  http.get('/api/v1/projects/:key/analyses/:analysisId/code/files', () => HttpResponse.json({
    analysis_id: 'an-001',
    head: { ref: 'refs/heads/main', commit: 'a1b2c3d', artifact_digest: 'sha256:abc123' },
    base: null,
    capabilities: { source: true, unified_diff: true, split_diff: false, line_coverage: true },
    files: [
      { path: 'internal/handlers/user.go', status: 'unchanged', language: 'go', lines: 342, source_available: true, source_reason: null },
      { path: 'internal/handlers/auth.go', status: 'unchanged', language: 'go', lines: 285, source_available: true, source_reason: null },
      { path: 'internal/handlers/scan.go', status: 'addition', language: 'go', lines: 156, source_available: true, source_reason: null },
      { path: 'internal/handlers/report.go', status: 'unchanged', language: 'go', lines: 198, source_available: true, source_reason: null },
      { path: 'internal/usecase/sca.go', status: 'unchanged', language: 'go', lines: 412, source_available: true, source_reason: null },
      { path: 'internal/usecase/sast.go', status: 'modification', language: 'go', lines: 523, source_available: true, source_reason: null },
      { path: 'internal/usecase/reachability.go', status: 'unchanged', language: 'go', lines: 267, source_available: true, source_reason: null },
      { path: 'internal/adapter/postgres.go', status: 'unchanged', language: 'go', lines: 380, source_available: true, source_reason: null },
      { path: 'internal/adapter/redis.go', status: 'unchanged', language: 'go', lines: 145, source_available: true, source_reason: null },
      { path: 'internal/adapter/s3.go', status: 'modification', language: 'go', lines: 92, source_available: true, source_reason: null },
      { path: 'cmd/synapse-api/main.go', status: 'unchanged', language: 'go', lines: 78, source_available: true, source_reason: null },
    ],
  })),
  http.get('/api/v1/projects/:key/analyses/:analysisId/code/file', ({ request }) => {
    // Real Go with the defect the findings describe, rather than "// Line 12: handler
    // implementation" repeated fifty times. A reader can see the concatenated query on line 42 and
    // match it to the SQL injection finding, which is what makes the demo worth reading.
    const path = new URL(request.url).searchParams.get('path') || 'internal/handlers/user.go'
    const SOURCES: Record<string, string> = {
      'internal/handlers/user.go': `package handlers

import (
\t"database/sql"
\t"encoding/json"
\t"net/http"
)

type UserHandler struct {
\tdb *sql.DB
}

func NewUserHandler(db *sql.DB) *UserHandler {
\treturn &UserHandler{db: db}
}

// Get returns one user. The id arrives from the path and is used unchanged.
func (h *UserHandler) Get(w http.ResponseWriter, r *http.Request) {
\tid := r.PathValue("id")
\tif id == "" {
\t\thttp.Error(w, "missing id", http.StatusBadRequest)
\t\treturn
\t}

\tuser, err := h.lookup(r.Context(), id)
\tif err != nil {
\t\t// The error is returned verbatim, so the caller sees the driver message.
\t\thttp.Error(w, err.Error(), http.StatusInternalServerError)
\t\treturn
\t}
\tif user == nil {
\t\thttp.Error(w, "not found", http.StatusNotFound)
\t\treturn
\t}

\tw.Header().Set("content-type", "application/json")
\t_ = json.NewEncoder(w).Encode(user)
}

type User struct {
\tID    string \`json:"id"\`
\tEmail string \`json:"email"\`
\tRole  string \`json:"role"\`
}

func (h *UserHandler) lookup(ctx context.Context, id string) (*User, error) {
\t// The id is concatenated into the statement instead of being bound as a parameter.
\tquery := "SELECT id, email, role FROM users WHERE id = '" + id + "'"

\trow := h.db.QueryRowContext(ctx, query)

\tvar u User
\tif err := row.Scan(&u.ID, &u.Email, &u.Role); err != nil {
\t\tif errors.Is(err, sql.ErrNoRows) {
\t\t\treturn nil, nil
\t\t}
\t\treturn nil, err
\t}
\treturn &u, nil
}`,
      'internal/handlers/auth.go': `package handlers

import (
\t"fmt"
\t"net/http"
)

// Login renders the sign-in page. The "next" parameter is echoed into the markup.
func Login(w http.ResponseWriter, r *http.Request) {
\tnext := r.URL.Query().Get("next")

\tw.Header().Set("content-type", "text/html")
\t// The value is written into the document without contextual encoding.
\tfmt.Fprintf(w, "<form action=\\"/session\\"><input type=hidden name=next value=%s></form>", next)
}

// Callback sends the browser on after sign-in.
func Callback(w http.ResponseWriter, r *http.Request) {
\tnext := r.URL.Query().Get("next")
\tif next == "" {
\t\tnext = "/dashboard"
\t}
\t// The destination is not checked against an allowlist.
\thttp.Redirect(w, r, next, http.StatusFound)
}`,
    }
    const content = SOURCES[path] ?? SOURCES['internal/handlers/user.go']
    const raw = content.split('\n')
    const from = Number(new URL(request.url).searchParams.get('from') ?? 1)
    const to = Number(new URL(request.url).searchParams.get('to') ?? raw.length)
    const slice = raw.slice(from - 1, to)
    return HttpResponse.json({
      analysis_id: 'an-001',
      head: { ref: 'refs/heads/main', commit: 'a1b2c3d', artifact_digest: 'sha256:abc123' },
      base: null,
      file: { path, status: 'unchanged', language: 'go', lines: raw.length, source_available: true, source_reason: null },
      from_line: from,
      to_line: from + slice.length - 1,
      total_lines: raw.length,
      lines: slice.map((content, i) => ({
        number: from + i,
        content,
        change: 'unchanged',
        duplicated: false,
        coverage: /^\s*(func|if|return|query|row|user|next)/.test(content) ? 'covered' : content.trim() === '' ? null : 'uncovered',
      })),
    })
  }),
  http.get('/api/v1/projects/:key/analyses/:analysisId/code/diff', () => HttpResponse.json({
    analysis_id: 'an-001',
    head: { ref: 'refs/heads/main', commit: 'a1b2c3d', artifact_digest: 'sha256:abc123' },
    base: { ref: 'refs/heads/main', commit: 'prev123', artifact_digest: 'sha256:def456' },
    file: { path: 'internal/usecase/sast.go', old_path: null, status: 'modification', language: 'go', lines: 523 },
    diff: {
      hunks: [{ old_start: 45, old_lines: 5, new_start: 45, new_lines: 8, header: '@@ -45,5 +45,8 @@', lines: [
        { type: 'context', content: 'func analyzeSAST(ctx context.Context, target string) error {', old_number: 45, new_number: 45 },
        { type: 'deletion', content: '\tresult, err := runScanner(target)', old_number: 46, new_number: null },
        { type: 'addition', content: '\tresult, err := runScannerWithTimeout(ctx, target, 5*time.Minute)', old_number: null, new_number: 46 },
        { type: 'addition', content: '\tif errors.Is(err, context.DeadlineExceeded) {', old_number: null, new_number: 47 },
        { type: 'addition', content: '\t\treturn fmt.Errorf("SAST scan timed out for %s: %w", target, err)', old_number: null, new_number: 48 },
        { type: 'addition', content: '\t}', old_number: null, new_number: 49 },
        { type: 'context', content: '\tif err != nil {', old_number: 47, new_number: 50 },
        { type: 'context', content: '\t\treturn err', old_number: 48, new_number: 51 },
      ] }],
    },
    capabilities: { source: { available: true, reason: null }, comparison: { available: true, reason: null }, unified_diff: { available: true, reason: null }, split_diff: { available: false, reason: 'not supported' }, highlighting: { available: true, reason: null } },
  })),

  // --- Rules ---
  http.get('/api/v1/rules', () => HttpResponse.json(RULES)),
  http.get('/api/v1/rules/:key', ({ params }) => {
    const r = RULES.find(rl => rl.key === params.key) ?? RULES[0]
    return HttpResponse.json({
      ...r,
      description: 'This rule detects potential security vulnerabilities in source code. It analyzes data flow paths to identify tainted inputs reaching sensitive sinks without proper sanitization.',
      rationale: 'Unsanitized user input flowing into security-sensitive operations can lead to injection attacks, data leaks, and unauthorized access.',
      html_description: '<p>Detects potential security issues by tracing data flow from sources to sinks.</p>',
      compliant_example: `// Compliant: parameterized query\nrows, err := db.Query("SELECT * FROM users WHERE id = $1", userID)`,
      noncompliant_example: `// Non-compliant: string concatenation in query\nrows, err := db.Query("SELECT * FROM users WHERE id = " + userID)`,
    })
  }),

  // --- Quality Gates & Profiles ---
  http.get('/api/v1/quality-gates', () => HttpResponse.json(QUALITY_GATES)),
  http.get('/api/v1/quality-profiles', () => HttpResponse.json(QUALITY_PROFILES)),

  // --- Audit ---
  http.get('/api/v1/audit', () => HttpResponse.json(AUDIT_LOG)),
  http.get('/api/v1/audit/verify', () => HttpResponse.json({ intact: true, verified: 25, unchained: 0, head: 'sha256:a4f8c2e91b3d7056ef12dc89ab34fe67cd890123', attestation: { algorithm: 'ed25519', key_id: 'prod-signing-key-01' } })),

  // --- Team ---
  http.get('/api/v1/users', () => HttpResponse.json(TEAM_MEMBERS)),
  http.post('/api/v1/users', async ({ request }) => {
    const body = await request.json() as { name: string; role: string }
    const newUser = { id: `user-${String(TEAM_MEMBERS.length + 1).padStart(3, '0')}`, name: body.name, role: body.role, disabled: false, createdAt: NOW }
    TEAM_MEMBERS.push(newUser as any)
    return HttpResponse.json({ user: newUser, apiKey: `syn_${Math.random().toString(36).slice(2, 18)}_${Math.random().toString(36).slice(2, 10)}` })
  }),

  // --- Cloud posture, write-up drafts, coverage windows, retro-hunt (wired routes, new UI) ---
  // Cloud posture (CSPM) run: POST accepts and returns a running run; GET completes it (poll).
  http.post('/api/v1/engagements/:id/cspm/runs', ({ params }) => HttpResponse.json({
    id: 'cspm-run-1', engagement_id: params.id, actor: 'you', status: 'running', complete: false,
    assets: 0, findings: 0, coverage_issues: [], error_code: '', evidence_refs: [], started_at: NOW, finished_at: null,
  }, { status: 202 })),
  http.get('/api/v1/engagements/:id/cspm/runs/:rid', ({ params }) => HttpResponse.json({
    id: params.rid, engagement_id: params.id, actor: 'you', status: 'succeeded', complete: true,
    assets: 214, findings: 9,
    coverage_issues: [{ scope: 'aws:123456789012', reason: 'CloudTrail not multi-region' }],
    error_code: '',
    evidence_refs: [{ scope_key: 'aws:123456789012', id: 'ev-cspm-1', hash: 'sha256:abcd' }],
    started_at: NOW, finished_at: NOW,
  })),

  // --- AI-proposed write-up drafts (PascalCase wire; the domain Draft has no JSON tags) ---
  http.get('/api/v1/engagements/:id/writeup-drafts', () => HttpResponse.json({ writeup_drafts: WRITEUP_DRAFTS })),
  http.post('/api/v1/engagements/:id/writeup-drafts/:did/edit', async ({ params, request }) => {
    const body = (await request.json()) as { description?: string; remediation?: string }
    const d = WRITEUP_DRAFTS.find((x) => x.ID === params.did) ?? WRITEUP_DRAFTS[0]
    return HttpResponse.json({ ...d, Description: body.description ?? d.Description, Remediation: body.remediation ?? d.Remediation })
  }),
  http.post('/api/v1/engagements/:id/writeup-drafts/:did/accept', ({ params }) => {
    const d = WRITEUP_DRAFTS.find((x) => x.ID === params.did) ?? WRITEUP_DRAFTS[0]
    return HttpResponse.json({ ...d, State: 'accepted', DecidedBy: 'you' })
  }),
  http.post('/api/v1/engagements/:id/writeup-drafts/:did/reject', ({ params }) => {
    const d = WRITEUP_DRAFTS.find((x) => x.ID === params.did) ?? WRITEUP_DRAFTS[0]
    return HttpResponse.json({ ...d, State: 'rejected', DecidedBy: 'you' })
  }),

  http.get('/api/v1/fleet/coverage-windows', () => HttpResponse.json({ coverage_windows: COVERAGE_WINDOWS })),
  http.get('/api/v1/fleet/workloads', () => HttpResponse.json({ workloads: [
    { cluster: 'prod-cluster', namespace: 'shop', kind: 'Deployment', name: 'checkout-api', service_account: 'checkout', images: [{ ref: 'registry.internal/checkout-api:1.4.2', digest: 'sha256:1111111111111111111111111111111111111111111111111111111111111111' }] },
    { cluster: 'prod-cluster', namespace: 'data', kind: 'StatefulSet', name: 'postgres', service_account: 'default', images: [{ ref: 'docker.io/library/postgres:16', digest: 'sha256:1111111111111111111111111111111111111111111111111111111111111111' }] },
    { cluster: 'prod-cluster', namespace: 'shop', kind: 'Deployment', name: 'web', service_account: 'default', images: [{ ref: 'docker.io/library/nginx:1.27', digest: 'sha256:2222222222222222222222222222222222222222222222222222222222222222' }] },
  ] })),

  http.post('/api/v1/fleet/assets/:id/retro-hunt', async ({ params, request }) => {
    const body = (await request.json()) as { around?: string; before_seconds?: number; after_seconds?: number }
    const around = body.around ? new Date(body.around) : new Date()
    const from = new Date(around.getTime() - (body.before_seconds ?? 900) * 1000).toISOString()
    const to = new Date(around.getTime() + (body.after_seconds ?? 900) * 1000).toISOString()
    return HttpResponse.json({
      AssetID: params.id,
      From: from,
      To: to,
      Truncated: false,
      Entries: [
        { OccurredAt: from, EntityKind: 'process', EntityID: 'pid-4821', Kind: 'process_exec', EventID: 'ev-1', Summary: 'curl spawned by bash (parent sshd)' },
        { OccurredAt: around.toISOString(), EntityKind: 'network', EntityID: 'conn-77', Kind: 'egress_connect', EventID: 'ev-2', Summary: 'outbound 443 to 203.0.113.9 (unclassified)' },
        { OccurredAt: to, EntityKind: 'file', EntityID: '/etc/cron.d/x', Kind: 'file_write', EventID: 'ev-3', Summary: 'new file written under /etc/cron.d' },
      ],
    })
  }),

  // --- Fleet management: desired capabilities, processes, agent admin, rollout ---
  // State and ProcessSnapshot have no Go json tags, so they answer PascalCase; keys/rollout are snake_case.
  http.get('/api/v1/fleet/assets/:id/desired-capabilities', ({ params }) =>
    HttpResponse.json({ TenantID: 'default', AssetID: params.id, PolicyID: 'pol-fleet', Capabilities: ['edr.process', 'edr.network'], Version: 3, Audit: { UpdatedBy: 'ana', UpdatedAt: '2026-09-05T09:00:00Z' } }),
  ),
  http.put('/api/v1/fleet/assets/:id/desired-capabilities', async ({ params, request }) => {
    const body = (await request.json()) as { capabilities?: string[] }
    return HttpResponse.json({ TenantID: 'default', AssetID: params.id, PolicyID: 'pol-fleet', Capabilities: body.capabilities ?? [], Version: 4, Audit: { UpdatedBy: 'ana', UpdatedAt: new Date().toISOString() } })
  }),
  http.delete('/api/v1/fleet/assets/:id/desired-capabilities', () => new HttpResponse(null, { status: 204 })),
  http.get('/api/v1/fleet/assets/:id/processes', ({ params }) =>
    HttpResponse.json({ processes: [
      { TenantID: 'default', AssetID: params.id, EntityID: 'e-4821', PID: 4821, Comm: 'nginx', Path: '/usr/sbin/nginx', Running: true, LastSeenAt: '2026-09-05T09:00:00Z' },
      { TenantID: 'default', AssetID: params.id, EntityID: 'e-22', PID: 22, Comm: 'sshd', Path: '/usr/sbin/sshd', Running: true, LastSeenAt: '2026-09-05T09:00:00Z' },
      { TenantID: 'default', AssetID: params.id, EntityID: 'e-991', PID: 991, Comm: 'cron', Path: '/usr/sbin/cron', Running: false, LastSeenAt: '2026-09-05T08:30:00Z' },
    ] }),
  ),
  http.post('/api/v1/fleet/assets/:id/behavior-baseline/rebaseline', ({ params }) => HttpResponse.json({ asset_id: params.id, rebaselined: true })),
  http.post('/api/v1/agents/enrolment-tokens', () => HttpResponse.json({ enrolment_token: `enrol_${Math.random().toString(36).slice(2, 10)}` }, { status: 201 })),
  http.post('/api/v1/agents/:id/revoke', ({ params }) => HttpResponse.json({ agent_id: params.id, state: 'revoked' })),
  http.get('/api/v1/agents/:id/keys', ({ params }) =>
    HttpResponse.json({ agent_id: params.id, keys: [
      { key_id: 'key-sign-2', purpose: 'signing', algorithm: 'ed25519', not_before: '2026-08-01T00:00:00Z', not_after: '2027-08-01T00:00:00Z', revoked: false, replaced_by: '' },
      { key_id: 'key-sign-1', purpose: 'signing', algorithm: 'ed25519', not_before: '2026-01-01T00:00:00Z', not_after: '2026-08-01T00:00:00Z', revoked: true, replaced_by: 'key-sign-2' },
    ] }),
  ),
  http.post('/api/v1/agents/:id/keys/:keyID/revoke', ({ params }) => HttpResponse.json({ agent_id: params.id, key_id: params.keyID, state: 'revoked' })),
  http.get('/api/v1/agents/rollout', ({ request }) => {
    const channel = new URL(request.url).searchParams.get('channel') || 'stable'
    return HttpResponse.json({ configured: true, rollout: { channel, target_version: '1.4.2', canary_groups: ['canary-a'], promoted_to_all: false, paused: false, updated_by: 'ana', updated_at: '2026-09-05T09:00:00Z' } })
  }),
  http.put('/api/v1/agents/rollout', async ({ request }) => {
    const channel = new URL(request.url).searchParams.get('channel') || 'stable'
    const body = (await request.json()) as { target_version?: string; canary_groups?: string[] }
    return HttpResponse.json({ configured: true, rollout: { channel, target_version: body.target_version ?? '1.4.2', canary_groups: body.canary_groups ?? [], promoted_to_all: false, paused: false, updated_by: 'ana', updated_at: new Date().toISOString() } })
  }),
  ...['promote', 'pause', 'resume'].map((verb) =>
    http.post(`/api/v1/agents/rollout/${verb}`, ({ request }) => {
      const channel = new URL(request.url).searchParams.get('channel') || 'stable'
      return HttpResponse.json({ configured: true, rollout: { channel, target_version: '1.4.2', canary_groups: ['canary-a'], promoted_to_all: verb === 'promote', paused: verb === 'pause', pause_reason: verb === 'pause' ? 'held for review' : '', updated_by: 'ana', updated_at: new Date().toISOString() } })
    }),
  ),

  // --- Technical asset relationship graph. Edge has no Go json tags: PascalCase wire. ---

  // --- DAST scan + runtime verification. Proposal/Decision/Result have no Go json tags: PascalCase. ---
  http.post('/api/v1/engagements/:id/dast/proposals', () =>
    HttpResponse.json({ Action: { ID: 'dast-act-1', Tool: 'dast', Action: 'scan', Target: { Kind: 'url', Value: 'https://staging.example.internal' }, EgressPreview: 'GET https://staging.example.internal (rate 2/s, <=200 req)', Risk: 'medium', Rationale: 'authenticated crawl and probe', ProposedAt: '2026-09-05T09:00:00Z' }, Decision: { State: 'pending' } }, { status: 202 }),
  ),
  http.post('/api/v1/engagements/:id/dast/proposals/:aid/run', () =>
    HttpResponse.json({ config_sha256: 'a1b2c3d4e5f60718293a4b5c6d7e8f90', incomplete: false, surface: { Requests: [{}, {}, {}] }, coverage: { Entries: [{}, {}] }, proofs: [
      { check_id: 'xss.reflected', version: '1', normalized_endpoint: 'GET /search?q=', hash: 'deadbeefdeadbeefdeadbeef' },
      { check_id: 'headers.missing_csp', version: '1', normalized_endpoint: 'GET /', hash: 'cafebabecafebabecafebabe' },
    ] }),
  ),
  http.get('/api/v1/engagements/:id/dast/runs/:rid', ({ params }) =>
    HttpResponse.json({ id: params.rid, engagement_id: params.id, status: 'succeeded', verdict: 'runtime_confirmed', http_status: 200, evidence_id: 'ev-dast-1', started_at: '2026-09-05T09:00:00Z', finished_at: '2026-09-05T09:01:00Z' }),
  ),
  http.post('/api/v1/engagements/:id/dast/approvals/:aid/decide', async ({ params, request }) => {
    const body = (await request.json()) as { approve?: boolean; reason?: string }
    return HttpResponse.json({ ActionID: params.aid, State: body.approve ? 'approved' : 'denied', DecidedBy: 'you', Reason: body.reason ?? '', DecidedAt: new Date().toISOString() })
  }),
  http.post('/api/v1/engagements/:id/judgments/:jid/runtime-verification/proposals', () =>
    HttpResponse.json({ Action: { ID: 'rtv-act-1', Tool: 'dast', Action: 'probe', Target: { Kind: 'url', Value: 'https://staging.example.internal/admin' }, EgressPreview: 'GET https://staging.example.internal/admin', Risk: 'low', Rationale: 'confirm exploitability of the SAST claim', ProposedAt: '2026-09-05T09:00:00Z' }, Decision: { State: 'pending' } }, { status: 202 }),
  ),
  http.post('/api/v1/engagements/:id/judgments/:jid/runtime-verification/proposals/:aid/run', () =>
    HttpResponse.json({ Proof: 'runtime_confirmed', Status: 200, Evidence: 'ev-rtv-1' }),
  ),
  http.post('/api/v1/engagements/:id/judgments/auto-verify', () =>
    HttpResponse.json({ attempted: 4, confirmed: 2, refuted: 1, skipped: 1, errors: 0 }),
  ),
  http.get('/api/v1/engagements/:id/judgments', ({ params }) =>
    HttpResponse.json({ judgments: [
      { ID: 'jud-sast-1', EngagementID: params.id, Capability: 'sast', SubjectKind: 'finding', SubjectID: 'f-1', State: 'proposed', EvidenceScore: 0, proposed_by: 'model:proposer', Version: 2, Claim: {} },
      { ID: 'jud-reach-1', EngagementID: params.id, Capability: 'reachability', SubjectKind: 'finding', SubjectID: 'f-2', State: 'proposed', EvidenceScore: 0, proposed_by: 'model:proposer', Version: 1, Claim: {} },
    ] }),
  ),

  // --- Detection provenance (snake_case-tagged) ---
  http.get('/api/v1/engagements/:id/detection-provenance', () =>
    HttpResponse.json({ provenance: [
      { tenant_id: 'default', engagement_id: 'eng', detection_id: 'det-a1b2c3', status: 'complete', evidence_id: 'ev-det-1', updated_at: '2026-09-05T09:00:00Z' },
      { tenant_id: 'default', engagement_id: 'eng', detection_id: 'det-d4e5f6', status: 'pending', evidence_id: '', updated_at: '2026-09-05T08:30:00Z' },
    ] }),
  ),
  http.get('/api/v1/engagements/:id/detections/:did/provenance', ({ params }) =>
    HttpResponse.json({ transitions: [
      { detection_id: params.did, sequence: 1, kind: 'received', status: 'pending', evidence_id: '', agent_id: 'agent-1', asset_id: 'asset-1', previous_hash: '', hash: '1111111111111111', occurred_at: '2026-09-05T08:59:00Z' },
      { detection_id: params.did, sequence: 2, kind: 'telemetry_durable', status: 'pending', evidence_id: '', agent_id: 'agent-1', asset_id: 'asset-1', previous_hash: '1111111111111111', hash: '2222222222222222', occurred_at: '2026-09-05T08:59:30Z' },
      { detection_id: params.did, sequence: 3, kind: 'commitment_sealed', status: 'complete', evidence_id: 'ev-det-1', agent_id: 'agent-1', asset_id: 'asset-1', previous_hash: '2222222222222222', hash: '3333333333333333', occurred_at: '2026-09-05T09:00:00Z' },
    ] }),
  ),

  // --- Vulnerability occurrence drill-down (events + risk are PascalCase; history is {items}) ---
  http.get('/api/v1/engagements/:id/vulnerability/occurrences/:oid/events', ({ params }) =>
    HttpResponse.json([
      { ID: 'occev-1', OccurrenceID: params.oid, EventType: 'detected', AdvisoryRevision: 1, FromState: '', ToState: 'detected', CreatedAt: '2026-09-01T09:00:00Z' },
      { ID: 'occev-2', OccurrenceID: params.oid, EventType: 'updated', AdvisoryRevision: 2, FromState: 'detected', ToState: 'detected', CreatedAt: '2026-09-04T09:00:00Z' },
    ]),
  ),
  http.get('/api/v1/engagements/:id/vulnerability/occurrences/:oid/risk', ({ params }) =>
    HttpResponse.json({ ID: 'occrisk-1', OccurrenceID: params.oid, Severity: 'high', CVSSScore: 7.5, KEV: true, EPSS: 0.42, Scope: 'runtime', Reachability: 'reachable', RiskScore: 8.1, Priority: 1, ReasonCodes: ['kev', 'reachable'], AssessedAt: '2026-09-05T09:00:00Z' }),
  ),
  http.get('/api/v1/engagements/:id/vulnerability/occurrences/:oid/risk/history', ({ params }) =>
    HttpResponse.json({ items: [
      { ID: 'occrisk-0', OccurrenceID: params.oid, Severity: 'high', CVSSScore: 7.5, KEV: false, EPSS: 0.1, RiskScore: 6.0, Priority: 2, ReasonCodes: [], AssessedAt: '2026-09-01T09:00:00Z' },
    ], next: null }),
  ),

  // --- Notification event catalog and custom message templates (#1370, #1373) ---
  http.get('/api/v1/notifications/event-types', () => HttpResponse.json({ items: NOTIFICATION_EVENT_TYPES })),
  http.get('/api/v1/notifications/templates', ({ request }) => {
    const query = new URL(request.url).searchParams
    const items = TEMPLATE_STORE.filter((t) =>
      (!query.get('event_type') || t.event_type === query.get('event_type')) &&
      (!query.get('family') || t.family === query.get('family')) &&
      (!query.get('locale') || t.locale === query.get('locale')) &&
      (!query.get('status') || t.status === query.get('status')),
    ).map(templateHead)
    return HttpResponse.json({ items })
  }),
  http.post('/api/v1/notifications/templates', async ({ request }) => {
    const body = (await request.json()) as { name: string; event_type: string; family: string; locale: string; fields: Record<string, string> }
    const rejected = mockTemplateRejection(body.fields, body.event_type)
    if (rejected) return HttpResponse.json(rejected, { status: 400 })
    const template: MockTemplate = {
      id: `tpl-${TEMPLATE_STORE.length + 1}-${Date.now().toString(36)}`, name: body.name, event_type: body.event_type,
      family: body.family, locale: body.locale, status: 'draft', active_version: 0, revision: 1,
      created_at: new Date().toISOString(), updated_at: new Date().toISOString(),
      versions: [mockTemplateVersion(1, body.fields)],
    }
    TEMPLATE_STORE.push(template)
    return HttpResponse.json(templateDetail(template), { status: 201 })
  }),
  http.get('/api/v1/notifications/templates/:nid', ({ params }) => {
    const template = TEMPLATE_STORE.find((t) => t.id === params.nid)
    return template ? HttpResponse.json(templateDetail(template)) : HttpResponse.json({ error: 'not found' }, { status: 404 })
  }),
  http.get('/api/v1/notifications/templates/:nid/versions', ({ params, request }) => {
    const template = TEMPLATE_STORE.find((t) => t.id === params.nid)
    if (!template) return HttpResponse.json({ error: 'not found' }, { status: 404 })
    // Newest first, older than `before`, at most `limit` (50 by default, 200 at most), as the server pages.
    const query = new URL(request.url).searchParams
    const before = Number(query.get('before')) || 0
    const limit = Math.min(Number(query.get('limit')) || 50, 200)
    const items = [...template.versions].reverse().filter((v) => before <= 0 || v.version < before).slice(0, limit)
    return HttpResponse.json({ items: items.map((v) => ({ ...v, tenant_id: 'tenant-dev', template_id: template.id })) })
  }),
  http.patch('/api/v1/notifications/templates/:nid', async ({ params, request }) => {
    const template = TEMPLATE_STORE.find((t) => t.id === params.nid)
    if (!template) return HttpResponse.json({ error: 'not found' }, { status: 404 })
    const body = (await request.json()) as { name?: string; fields: Record<string, string>; revision: number }
    if (body.revision !== template.revision) return HttpResponse.json({ error: 'stale revision' }, { status: 409 })
    const rejected = mockTemplateRejection(body.fields, template.event_type)
    if (rejected) return HttpResponse.json(rejected, { status: 400 })
    if (body.name) template.name = body.name
    template.versions.push(mockTemplateVersion(template.versions.length + 1, body.fields))
    template.revision++
    template.updated_at = new Date().toISOString()
    return HttpResponse.json(templateDetail(template))
  }),
  http.post('/api/v1/notifications/templates/:nid/:action', async ({ params, request }) => {
    const template = TEMPLATE_STORE.find((t) => t.id === params.nid)
    if (!template) return HttpResponse.json({ error: 'not found' }, { status: 404 })
    const body = (await request.json()) as { revision: number; version?: number }
    if (body.revision !== template.revision) return HttpResponse.json({ error: 'stale revision' }, { status: 409 })
    let archived: string | undefined
    if (params.action === 'archive') {
      template.status = 'archived'
    } else if (params.action === 'activate' || params.action === 'rollback') {
      const version = body.version || template.versions.length
      if (params.action === 'rollback' && template.status === 'active' && template.active_version === version) {
        return HttpResponse.json({ error: 'version already renders' }, { status: 409 })
      }
      for (const other of TEMPLATE_STORE) {
        if (other !== template && other.status === 'active' && other.event_type === template.event_type && other.family === template.family && other.locale === template.locale) {
          other.status = 'archived'
          other.revision++
          archived = other.id
        }
      }
      template.status = 'active'
      template.active_version = version
    } else {
      return HttpResponse.json({ error: 'not found' }, { status: 404 })
    }
    template.revision++
    template.updated_at = new Date().toISOString()
    return HttpResponse.json({ ...templateDetail(template), archived_template_id: archived })
  }),

  http.get('/api/v1/engagements/:id/report.:format', ({ request, params }) => demoReport(request, String(params.id), ENGAGEMENTS.find(e => e.id === params.id)?.name ?? 'Assessment', FINDINGS)),

  // --- Catch-all fallback ---
  // Anything the hand-written handlers above do not cover falls through to the fixtures generated
  // from api/openapi.yaml, so a screen reaches a schema-shaped answer instead of a 404. A route the
  // spec does not describe either is still a 404 and still warns, which is the signal that the
  // dashboard calls something undocumented.
  http.get('/api/v1/*', ({ request }) => {
    const { pathname } = new URL(request.url)
    const generated = matchGenerated('GET', pathname)
    if (generated.found) {
      return generated.body === null ? new HttpResponse(null, { status: 204 }) : HttpResponse.json(generated.body)
    }
    console.warn('[MSW] Unhandled GET:', pathname)
    // api/testdata/openapi-coverage-debt.txt tracks 156 routes the router serves and the spec does
    // not describe, so the generated layer cannot shape them. In the playground a 404 on one of
    // those can leave a screen on its spinner, which reads as a broken site; a collection-shaped
    // empty answer renders the screen's empty state instead. A normal dev run keeps the 404, so the
    // signal that a route is unmocked is not softened where it is being worked on.
    if (import.meta.env.VITE_PLAYGROUND === '1') {
      const last = pathname.split('/').filter(Boolean).pop() ?? ''
      const collection = /s$/.test(last) && !/status|address|analysis/.test(last)
      return HttpResponse.json(collection ? { items: [], total: 0, truncated: false } : {})
    }
    return HttpResponse.json({ error: 'Not mocked' }, { status: 404 })
  }),
  ...(['post', 'patch', 'delete', 'put'] as const).map((method) =>
    http[method]('/api/v1/*', ({ request }) => {
      if (import.meta.env.VITE_PLAYGROUND !== '1') {
        const generated = matchGenerated(method.toUpperCase(), new URL(request.url).pathname)
        return HttpResponse.json(generated.found && generated.body !== null ? generated.body : { ok: true })
      }
      return HttpResponse.json({ error: 'This action is not simulated in the playground.', message: 'This action is not simulated. Continue with a guided chapter to explore a supported workflow.' }, { status: 422 })
    }),
  ),
]
