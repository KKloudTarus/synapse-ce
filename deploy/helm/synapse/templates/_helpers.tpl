{{- define "synapse.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "synapse.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name (include "synapse.name" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "synapse.labels" -}}
app.kubernetes.io/name: {{ include "synapse.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end }}

{{- define "synapse.selectorLabels" -}}
app.kubernetes.io/name: {{ include "synapse.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "synapse.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "synapse.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- required "serviceAccount.name is required when serviceAccount.create is false" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- /* Production pins an immutable digest. A `tag` (dev/kind/local, where a locally-loaded image has no
       registry digest) overrides it; the production render_test forbids tag-qualified images. */ -}}
{{- define "synapse.image" -}}
{{- if .tag -}}
{{- printf "%s:%s" .repository .tag }}
{{- else -}}
{{- printf "%s@%s" .repository .digest }}
{{- end -}}
{{- end }}

{{- /* synapse.controlImageValues picks the image the control workloads run: the API, a data-only worker
       and the migration Job (#1559 section 6). controlImage carries no broker, sandbox helper or scanner.
       An install that has not set controlImage.digest (or a dev tag) keeps running everything from
       `image`, so upgrading the chart alone changes no pod's image. */ -}}
{{- define "synapse.controlImageValues" -}}
{{- $c := .Values.controlImage | default dict -}}
{{- if or $c.digest $c.tag -}}
{{- toYaml $c -}}
{{- else -}}
{{- toYaml .Values.image -}}
{{- end -}}
{{- end }}

{{- define "synapse.controlImage" -}}
{{- include "synapse.image" (include "synapse.controlImageValues" . | fromYaml) -}}
{{- end }}

{{- define "synapse.controlImagePullPolicy" -}}
{{- (include "synapse.controlImageValues" . | fromYaml).pullPolicy -}}
{{- end }}

{{- /* synapse.workerDataOnly is "true" when worker.profile runs no tool: control and the data-only
       legacy roles. Such a worker gets no broker socket, grant token or sandbox, runs from the control
       image and is placed with the control plane. */ -}}
{{- define "synapse.workerDataOnly" -}}
{{- if has .Values.worker.profile (list "control" "integrations" "lifecycle" "notifications") -}}true{{- end -}}
{{- end }}

{{- /* synapse.workerRendered is "true" when the chart renders the worker Deployment. inClusterBroker
       renders it for any profile, as before. externalNative renders it only for a data-only profile with
       worker.enabled: that is the control-background tier on Kubernetes, while the execution tier runs
       on native hosts. controlPlaneOnly never renders it. */ -}}
{{- define "synapse.workerRendered" -}}
{{- $mode := include "synapse.executionMode" . -}}
{{- if eq $mode "inClusterBroker" -}}true
{{- else if and (eq $mode "externalNative") .Values.worker.enabled (include "synapse.workerDataOnly" .) -}}true
{{- end -}}
{{- end }}

{{- /* synapse.workerPlacement returns the worker's nodeSelector and tolerations. An execution role
       co-schedules with the broker DaemonSet. A data-only role uses worker.nodeSelector and
       worker.tolerations, and inherits the API's when they are empty, so a control worker lands in the
       control compute pool and the governed data region unless placed on purpose. */ -}}
{{- define "synapse.workerPlacement" -}}
{{- if include "synapse.workerDataOnly" . -}}
nodeSelector: {{ (.Values.worker.nodeSelector | default .Values.api.nodeSelector) | default dict | toJson }}
tolerations: {{ (.Values.worker.tolerations | default .Values.api.tolerations) | default list | toJson }}
{{- else -}}
nodeSelector: {{ .Values.egressBroker.nodeSelector | default dict | toJson }}
tolerations: {{ .Values.egressBroker.tolerations | default list | toJson }}
{{- end -}}
{{- end }}

{{- define "synapse.podSecurityContext" -}}
{{- toYaml .Values.podSecurityContext }}
{{- end }}

{{- define "synapse.containerSecurityContext" -}}
{{- toYaml .Values.containerSecurityContext }}
{{- end }}

{{- define "synapse.topologySpreadConstraints" -}}
{{- $root := index . 0 -}}
{{- $component := index . 1 -}}
{{- range $constraint := $root.Values.topologySpreadConstraints }}
- maxSkew: {{ $constraint.maxSkew }}
  topologyKey: {{ $constraint.topologyKey }}
  whenUnsatisfiable: {{ $constraint.whenUnsatisfiable }}
  labelSelector:
    matchLabels:
      {{- include "synapse.selectorLabels" $root | nindent 6 }}
      app.kubernetes.io/component: {{ $component }}
{{- end }}
{{- end }}

{{- /*
synapse.executionMode selects one of three placements for the untrusted-tool execution tier:
  controlPlaneOnly - API serves and runs OFFLINE scans in-process (SCA/SAST/secrets/IaC/SBOM). Non-production,
                     sandbox off, so it BOOTS on any node (managed EKS, kind, restricted PSA). No egress-enforced
                     execution: DAST, live recon, CSPM, and remote git-clone/image-pull fail closed.
  externalNative   - Production control plane on k8s; the execution tier (synapse-worker + root egress-broker)
                     runs on NATIVE hosts (ADR 0008). Requires api.grantAuthority.enabled. No worker in-cluster.
  inClusterBroker  - Production; runs the execution tier IN-cluster via a privileged egress-broker DaemonSet on
                     capable, tainted/labelled nodes (self-managed / Karpenter custom AMI permitting unprivileged
                     user namespaces). Worker pods stay capless and reach the node-local broker socket.
*/ -}}
{{- define "synapse.executionMode" -}}
{{- $m := default "controlPlaneOnly" .Values.execution.mode -}}
{{- if not (has $m (list "controlPlaneOnly" "externalNative" "inClusterBroker")) -}}
{{- fail (printf "execution.mode must be one of controlPlaneOnly|externalNative|inClusterBroker, got %q" $m) -}}
{{- end -}}
{{- $m -}}
{{- end }}

{{- /*
synapse.validate is a render-time guard that fails with a clear message instead of shipping a chart that
CrashLoopBackOffs. externalNative/inClusterBroker are production and REQUIRE the grant-authority listener so the
API can sign per-run egress grants (config.go ValidateEgressGrantPosture); inClusterBroker additionally needs the
broker DaemonSet enabled and an execution node selector.
*/ -}}
{{- define "synapse.validate" -}}
{{- $mode := include "synapse.executionMode" . -}}
{{- /* /var/lib/synapse holds the Code view's captured source, project uploads and engagement sources.
       An emptyDir is pod-local, so a second replica cannot read what the first one captured: the Code
       view answers "source artifact is missing from this server's storage" for every request that does
       not reach the pod that ran the analysis, and a restart discards all of it. This was silent, which
       is why it shipped. api.persistence with a ReadWriteMany claim is the fix; acknowledgeEphemeral is
       for an install where nothing reads that data. */ -}}
{{- if gt (int .Values.api.replicaCount) 1 -}}
{{- if not .Values.api.persistence.acknowledgeEphemeral -}}
{{- if not .Values.api.persistence.enabled -}}
{{- fail (printf "api.replicaCount=%d with api.persistence.enabled=false puts /var/lib/synapse on a per-pod emptyDir, so the Code view cannot read source captured by another replica and a restart discards project uploads and engagement sources. Set api.persistence.enabled=true with a ReadWriteMany claim (EFS, Filestore, Azure Files), or api.replicaCount=1, or api.persistence.acknowledgeEphemeral=true if nothing reads that data" (int .Values.api.replicaCount)) -}}
{{- end -}}
{{- if not (has "ReadWriteMany" .Values.api.persistence.accessModes) -}}
{{- fail (printf "api.replicaCount=%d needs api.persistence.accessModes to include ReadWriteMany: a ReadWriteOnce volume attaches to one node, so the other replicas start without /var/lib/synapse or fail to schedule. Use a filesystem storage class, or api.replicaCount=1" (int .Values.api.replicaCount)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if or (eq $mode "externalNative") (eq $mode "inClusterBroker") -}}
{{- if not .Values.api.grantAuthority.enabled -}}
{{- fail (printf "execution.mode=%s is a production posture and requires api.grantAuthority.enabled=true so the API can sign egress grants" $mode) -}}
{{- end -}}
{{- end -}}
{{- if or (eq $mode "externalNative") (eq $mode "inClusterBroker") -}}
{{- if not .Values.objectStore.useSSL -}}
{{- fail "objectStore.useSSL must be true in a production execution.mode; plaintext blob transport is only permitted in controlPlaneOnly (local/dev)" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.fleet.enabled (or (eq $mode "externalNative") (eq $mode "inClusterBroker")) -}}
{{- if or (not .Values.fleet.clientCertHeader) (not .Values.fleet.clientCertHost) (not .Values.fleet.enrollmentHost) -}}
{{- fail "production fleet.enabled requires fleet.clientCertHeader, fleet.clientCertHost, and fleet.enrollmentHost" -}}
{{- end -}}
{{- if eq (lower .Values.fleet.clientCertHost) (lower .Values.fleet.enrollmentHost) -}}
{{- fail "fleet.clientCertHost and fleet.enrollmentHost must be distinct" -}}
{{- end -}}
{{- end -}}
{{- if .Values.responseExecution.enabled -}}
{{- if not (and .Values.fleet.enabled .Values.fleet.assetsEnabled .Values.fleet.hostIngestEnabled .Values.fleet.telemetryIngestEnabled .Values.fleet.keyRegistrationEnabled) -}}
{{- fail "responseExecution.enabled requires fleet transport, assets, host ingest, telemetry ingest, and key registration" -}}
{{- end -}}
{{- if not .Values.existingSecrets.cryptography.responseCommandSigningKey.name -}}
{{- fail "existingSecrets.cryptography.responseCommandSigningKey.name is required when responseExecution.enabled" -}}
{{- end -}}
{{- if not .Values.existingSecrets.cryptography.responseCommandSigningKey.key -}}
{{- fail "existingSecrets.cryptography.responseCommandSigningKey.key is required when responseExecution.enabled" -}}
{{- end -}}
{{- end -}}
{{- if eq $mode "inClusterBroker" -}}
{{- if not .Values.egressBroker.enabled -}}
{{- fail "execution.mode=inClusterBroker requires egressBroker.enabled=true (the privileged per-run egress broker DaemonSet)" -}}
{{- end -}}
{{- if not .Values.egressBroker.nodeSelector -}}
{{- fail "execution.mode=inClusterBroker requires egressBroker.nodeSelector to pin the broker and worker to execution-capable nodes (unprivileged userns + delegated cgroup v2)" -}}
{{- end -}}
{{- if not .Values.egressBroker.privileged -}}
{{- fail "execution.mode=inClusterBroker requires egressBroker.privileged=true: the broker mounts /run/netns with mountPropagation Bidirectional so a per-run netns is visible to the worker, and the kubelet allows bidirectional propagation only on a privileged container. The capability-scoped path is rejected by the API server (\"Bidirectional mount propagation is available only to privileged containers\"), so this fails at render time instead. Use execution.mode=externalNative to keep execution off the cluster" -}}
{{- end -}}
{{- end -}}
{{- end }}

{{- /* synapse.workerEgressEnv wires the worker to the control-plane grant authority and the node-local broker socket. */ -}}
{{- define "synapse.workerEgressEnv" -}}
- name: SYNAPSE_EGRESS_GRANT_AUTHORITY_URL
  value: {{ required "egressBroker.grantAuthorityURL is required for inClusterBroker" .Values.egressBroker.grantAuthorityURL | quote }}
- name: SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN
  valueFrom: {secretKeyRef: {name: {{ required "existingSecrets.egressGrant.authorityToken.name is required" .Values.existingSecrets.egressGrant.authorityToken.name }}, key: {{ required "existingSecrets.egressGrant.authorityToken.key is required" .Values.existingSecrets.egressGrant.authorityToken.key }}}}
- name: SYNAPSE_EGRESS_BROKER_SOCKET
  value: {{ .Values.egressBroker.socketHostPath }}/egress-broker.sock
{{- end }}

{{- define "synapse.runtimeEnv" -}}
{{- $mode := include "synapse.executionMode" . -}}
{{- if eq $mode "controlPlaneOnly" }}
- name: SYNAPSE_ENV
  value: development
- name: SYNAPSE_SANDBOX_ENABLED
  value: "false"
{{- else }}
- name: SYNAPSE_ENV
  value: production
- name: SYNAPSE_SANDBOX_ENABLED
  value: "true"
{{- /* SYNAPSE_TOOL_EXECUTION_MODE is per role: dispatch-only on the API (api.yaml), worker on the worker
       (worker.yaml). synapse-worker refuses dispatch-only, so it cannot be shared here. */}}
{{- end }}
- name: SYNAPSE_DB_AUTO_MIGRATE
  value: "false"
- name: SYNAPSE_BLOB_ENDPOINT
  value: {{ required "objectStore.endpoint is required" .Values.objectStore.endpoint | quote }}
- name: SYNAPSE_BLOB_BUCKET
  value: {{ required "objectStore.bucket is required" .Values.objectStore.bucket | quote }}
- name: SYNAPSE_BLOB_USE_SSL
  value: {{ .Values.objectStore.useSSL | quote }}
- name: SYNAPSE_API_TOKEN
  valueFrom: {secretKeyRef: {name: {{ required "existingSecrets.apiToken.name is required" .Values.existingSecrets.apiToken.name }}, key: {{ required "existingSecrets.apiToken.key is required" .Values.existingSecrets.apiToken.key }}}}
{{- /* The DDL (owner) credential is deliberately absent: only the migration Job receives it, through
       synapse.migrateEnv. The API and the workers run with SYNAPSE_DB_AUTO_MIGRATE=false and need only
       the runtime role (#1559 section 6, AC03). */}}
- name: SYNAPSE_DB_DSN
  valueFrom: {secretKeyRef: {name: {{ required "existingSecrets.database.runtime.name is required" .Values.existingSecrets.database.runtime.name }}, key: {{ required "existingSecrets.database.runtime.key is required" .Values.existingSecrets.database.runtime.key }}}}
- name: SYNAPSE_BLOB_ACCESS_KEY
  valueFrom: {secretKeyRef: {name: {{ required "existingSecrets.objectStore.accessKey.name is required" .Values.existingSecrets.objectStore.accessKey.name }}, key: {{ required "existingSecrets.objectStore.accessKey.key is required" .Values.existingSecrets.objectStore.accessKey.key }}}}
- name: SYNAPSE_BLOB_SECRET_KEY
  valueFrom: {secretKeyRef: {name: {{ required "existingSecrets.objectStore.secretKey.name is required" .Values.existingSecrets.objectStore.secretKey.name }}, key: {{ required "existingSecrets.objectStore.secretKey.key is required" .Values.existingSecrets.objectStore.secretKey.key }}}}
- name: SYNAPSE_VAULT_MASTER_KEY
  valueFrom: {secretKeyRef: {name: {{ required "existingSecrets.cryptography.vaultMasterKey.name is required" .Values.existingSecrets.cryptography.vaultMasterKey.name }}, key: {{ required "existingSecrets.cryptography.vaultMasterKey.key is required" .Values.existingSecrets.cryptography.vaultMasterKey.key }}}}
- name: SYNAPSE_EVIDENCE_SIGNING_SEED
  valueFrom: {secretKeyRef: {name: {{ required "existingSecrets.cryptography.evidenceSigningSeed.name is required" .Values.existingSecrets.cryptography.evidenceSigningSeed.name }}, key: {{ required "existingSecrets.cryptography.evidenceSigningSeed.key is required" .Values.existingSecrets.cryptography.evidenceSigningSeed.key }}}}
- name: SYNAPSE_MEASURE_CURSOR_SECRET
  valueFrom: {secretKeyRef: {name: {{ required "existingSecrets.cryptography.measureCursorSecret.name is required" .Values.existingSecrets.cryptography.measureCursorSecret.name }}, key: {{ required "existingSecrets.cryptography.measureCursorSecret.key is required" .Values.existingSecrets.cryptography.measureCursorSecret.key }}}}
- name: SYNAPSE_ASSESSMENT_CYCLE_API_ENABLED
  value: {{ .Values.api.assessmentCycleApi.enabled | quote }}
- name: SYNAPSE_ASSESSMENT_CYCLE_DUAL_WRITE_ENABLED
  value: {{ .Values.api.assessmentCycleApi.dualWriteEnabled | quote }}
- name: SYNAPSE_ASSESSMENT_CYCLE_DUAL_WRITE_TENANTS
  value: {{ join "," .Values.api.assessmentCycleApi.dualWriteTenants | quote }}
- name: SYNAPSE_ASSESSMENT_SNAPSHOT_ENABLED
  value: {{ .Values.api.assessmentCycleApi.snapshotEnabled | quote }}
- name: SYNAPSE_ASSESSMENT_SNAPSHOT_COMPLETION_ENABLED
  value: {{ .Values.api.assessmentCycleApi.snapshotCompletionEnabled | quote }}
- name: SYNAPSE_ASSESSMENT_SNAPSHOT_COMPLETION_TENANTS
  value: {{ join "," .Values.api.assessmentCycleApi.snapshotCompletionTenants | quote }}
- name: SYNAPSE_ASSESSMENT_IDENTITY_COMPARISON_SHADOW_ENABLED
  value: {{ .Values.api.assessmentCycleApi.identityComparisonShadowEnabled | quote }}
- name: SYNAPSE_ASSESSMENT_IDENTITY_COMPARISON_SHADOW_TENANTS
  value: {{ join "," .Values.api.assessmentCycleApi.identityComparisonShadowTenants | quote }}
- name: SYNAPSE_ASSESSMENT_LIFECYCLE_READ_ENABLED
  value: {{ .Values.api.assessmentCycleApi.lifecycleReadEnabled | quote }}
- name: SYNAPSE_ASSESSMENT_LIFECYCLE_READ_TENANTS
  value: {{ join "," .Values.api.assessmentCycleApi.lifecycleReadTenants | quote }}
- name: SYNAPSE_ASSESSMENT_LIFECYCLE_UI_DEFAULT_ENABLED
  value: {{ .Values.api.assessmentCycleApi.lifecycleUiDefaultEnabled | quote }}
- name: SYNAPSE_ASSESSMENT_LIFECYCLE_UI_DEFAULT_TENANTS
  value: {{ join "," .Values.api.assessmentCycleApi.lifecycleUiDefaultTenants | quote }}
- name: SYNAPSE_ASSESSMENT_CLOSURE_REPORT_ENABLED
  value: {{ .Values.api.assessmentCycleApi.closureReportEnabled | quote }}
- name: SYNAPSE_ASSESSMENT_MIGRATION_BATCH_SIZE
  value: {{ .Values.api.assessmentCycleApi.migrationBatchSize | quote }}
- name: SYNAPSE_ASSESSMENT_PROCESS_TENANT_JOBS
  value: {{ .Values.api.assessmentCycleApi.processTenantJobs | quote }}
- name: SYNAPSE_ASSESSMENT_COMPARISON_BACKLOG_WARNING
  value: {{ .Values.api.assessmentCycleApi.comparisonBacklogWarning | quote }}
- name: SYNAPSE_ASSESSMENT_COMPARISON_BACKLOG_HARD_LIMIT
  value: {{ .Values.api.assessmentCycleApi.comparisonBacklogHardLimit | quote }}
- name: SYNAPSE_VULNERABILITY_PROVIDER_SYNC_ENABLED
  value: {{ .Values.vulnerabilityIntelligence.providerSyncEnabled | quote }}
- name: SYNAPSE_VULNERABILITY_SYNC_SCHEDULER_INTERVAL
  value: {{ .Values.vulnerabilityIntelligence.syncSchedulerInterval | quote }}
- name: SYNAPSE_VULNERABILITY_SYNC_STALE_AFTER
  value: {{ .Values.vulnerabilityIntelligence.syncStaleAfter | quote }}
- name: SYNAPSE_VULNERABILITY_SYNC_SCHEDULER_DISPATCH_LIMIT
  value: {{ .Values.vulnerabilityIntelligence.syncDispatchLimit | quote }}
- name: SYNAPSE_VULNERABILITY_OCCURRENCE_WRITES_ENABLED
  value: {{ .Values.vulnerabilityIntelligence.occurrenceWritesEnabled | quote }}
- name: SYNAPSE_VULNERABILITY_FINDING_PROJECTION_ENABLED
  value: {{ .Values.vulnerabilityIntelligence.findingProjectionEnabled | quote }}
- name: SYNAPSE_VULNERABILITY_ACTIONS_ENABLED
  value: {{ .Values.vulnerabilityIntelligence.actionsEnabled | quote }}
- name: SYNAPSE_VULNERABILITY_NOTIFICATIONS_ENABLED
  value: {{ .Values.vulnerabilityIntelligence.notificationsEnabled | quote }}
- name: SYNAPSE_VULNERABILITY_DRY_RUN_ENABLED
  value: {{ .Values.vulnerabilityIntelligence.dryRunEnabled | quote }}
- name: SYNAPSE_VULNERABILITY_TENANT_ALLOWLIST
  value: {{ join "," .Values.vulnerabilityIntelligence.tenantAllowlist | quote }}
- name: SYNAPSE_VULNERABILITY_MAINTENANCE_INTERVAL
  value: {{ .Values.vulnerabilityIntelligence.maintenance.interval | quote }}
- name: SYNAPSE_VULNERABILITY_MAINTENANCE_DELETE_ENABLED
  value: {{ .Values.vulnerabilityIntelligence.maintenance.deleteEnabled | quote }}
- name: SYNAPSE_VULNERABILITY_RAW_PAYLOAD_RETENTION
  value: {{ .Values.vulnerabilityIntelligence.maintenance.rawPayloadRetention | quote }}
- name: SYNAPSE_VULNERABILITY_SYNC_RUN_RETENTION
  value: {{ .Values.vulnerabilityIntelligence.maintenance.syncRunRetention | quote }}
- name: SYNAPSE_VULNERABILITY_RESOLVED_OCCURRENCE_RETENTION
  value: {{ .Values.vulnerabilityIntelligence.maintenance.resolvedOccurrenceRetention | quote }}
- name: SYNAPSE_VULNERABILITY_UNREFERENCED_ADVISORY_RETENTION
  value: {{ .Values.vulnerabilityIntelligence.maintenance.unreferencedAdvisoryRetention | quote }}
- name: SYNAPSE_VULNERABILITY_MAINTENANCE_BATCH_SIZE
  value: {{ .Values.vulnerabilityIntelligence.maintenance.batchSize | quote }}
{{- if .Values.oidc.enabled }}
- name: SYNAPSE_OIDC_ENABLED
  value: "true"
- name: SYNAPSE_OIDC_ISSUER
  value: {{ required "oidc.issuer is required when oidc.enabled" .Values.oidc.issuer | quote }}
- name: SYNAPSE_OIDC_CLIENT_ID
  value: {{ required "oidc.clientID is required when oidc.enabled" .Values.oidc.clientID | quote }}
- name: SYNAPSE_OIDC_REDIRECT_URL
  value: {{ required "oidc.redirectURL is required when oidc.enabled" .Values.oidc.redirectURL | quote }}
- name: SYNAPSE_OIDC_FRONTEND_URL
  value: {{ required "oidc.frontendURL is required when oidc.enabled" .Values.oidc.frontendURL | quote }}
- name: SYNAPSE_OIDC_TENANT_ID
  value: {{ required "oidc.tenantID is required when oidc.enabled" .Values.oidc.tenantID | quote }}
{{- with .Values.oidc.groupRoleMapping }}
{{- /* Deprecated: provider groups no longer assign roles. Passed through only so the API logs its deprecation warning. */}}
- name: SYNAPSE_OIDC_GROUP_ROLE_MAPPING
  value: {{ join "," . | quote }}
{{- end }}
- name: SYNAPSE_OIDC_TRANSACTION_TTL
  value: {{ .Values.oidc.transactionTTL | quote }}
- name: SYNAPSE_OIDC_SESSION_TTL
  value: {{ .Values.oidc.sessionTTL | quote }}
- name: SYNAPSE_OIDC_CLIENT_SECRET
  valueFrom: {secretKeyRef: {name: {{ required "existingSecrets.oidc.clientSecret.name is required when oidc.enabled" .Values.existingSecrets.oidc.clientSecret.name }}, key: {{ required "existingSecrets.oidc.clientSecret.key is required when oidc.enabled" .Values.existingSecrets.oidc.clientSecret.key }}}}
{{- end }}
{{- /* Scan-time settings. Every one of these only exists on the component that runs a scan, and each is
     omitted entirely when unset so the binary keeps its own default rather than being handed an empty value. */}}
{{- with .Values.scan }}
{{- if .maxWorkspaceBytes }}
- name: SYNAPSE_MAX_WORKSPACE_BYTES
  value: {{ .maxWorkspaceBytes | quote }}
{{- end }}
{{- if .sastSourceBudgetBytes }}
- name: SYNAPSE_SAST_SOURCE_BUDGET_BYTES
  value: {{ .sastSourceBudgetBytes | quote }}
{{- end }}
{{- if .mavenPomCache }}
- name: SYNAPSE_MAVEN_POM_CACHE
  value: {{ .mavenPomCache | quote }}
{{- end }}
{{- if .mavenAllowPrivateRepos }}
- name: SYNAPSE_MAVEN_ALLOW_PRIVATE_REPOS
  value: "true"
{{- end }}
{{- end }}
{{- /* extraEnv is the escape hatch. Without it every new SYNAPSE_* setting is unreachable through this chart
     until someone adds a template line, which is how a chart drifts permanently behind the code. */}}
{{- with .Values.extraEnv }}
{{- toYaml . | nindent 0 }}
{{- end }}
{{- end }}

{{- /* synapse.fleetResponseEnv is the fleet ingestion, correlation and live response configuration. The
       API reads it, and so does a control worker under singletonOwner=control, which runs the promotion,
       detection and response reconcilers the API ran before and must read the same switches. The fleet
       signer key and the halt writer stay out of it: each workload adds the identities it needs. */ -}}
{{- define "synapse.fleetResponseEnv" -}}
- name: SYNAPSE_FLEET_ENABLED
  value: {{ .Values.fleet.enabled | quote }}
- name: SYNAPSE_FLEET_ASSETS_ENABLED
  value: {{ .Values.fleet.assetsEnabled | quote }}
- name: SYNAPSE_FLEET_HOST_INGEST_ENABLED
  value: {{ .Values.fleet.hostIngestEnabled | quote }}
- name: SYNAPSE_FLEET_TELEMETRY_INGEST_ENABLED
  value: {{ .Values.fleet.telemetryIngestEnabled | quote }}
- name: SYNAPSE_FLEET_DETECTION_INGEST_ENABLED
  value: {{ .Values.fleet.detectionIngestEnabled | quote }}
- name: SYNAPSE_FLEET_KEY_REGISTRATION_ENABLED
  value: {{ .Values.fleet.keyRegistrationEnabled | quote }}
- name: SYNAPSE_FLEET_CLIENT_CERT_HEADER
  value: {{ .Values.fleet.clientCertHeader | quote }}
- name: SYNAPSE_FLEET_CLIENT_CERT_HOST
  value: {{ .Values.fleet.clientCertHost | quote }}
- name: SYNAPSE_FLEET_ENROLLMENT_HOST
  value: {{ .Values.fleet.enrollmentHost | quote }}
- name: SYNAPSE_FLEET_STALE_AFTER
  value: {{ .Values.fleet.staleAfter | quote }}
- name: SYNAPSE_FLEET_CORRELATION_ENABLED
  value: {{ .Values.fleet.correlation.enabled | quote }}
- name: SYNAPSE_FLEET_CORRELATION_WINDOW
  value: {{ .Values.fleet.correlation.window | quote }}
- name: SYNAPSE_FLEET_CORRELATION_ALLOWED_LATENESS
  value: {{ .Values.fleet.correlation.allowedLateness | quote }}
- name: SYNAPSE_FLEET_CORRELATION_MAX_PER_INCIDENT
  value: {{ .Values.fleet.correlation.maxPerIncident | quote }}
- name: SYNAPSE_RESPONSE_EXECUTION_ENABLED
  value: {{ .Values.responseExecution.enabled | quote }}
{{- if .Values.responseExecution.enabled }}
- name: SYNAPSE_RESPONSE_COMMAND_SIGNING_KEY_FILE
  value: /etc/synapse/response-command-signing/key
{{- end }}
- name: SYNAPSE_RESPONSE_COMMAND_TTL
  value: {{ .Values.responseExecution.commandTTL | quote }}
- name: SYNAPSE_RESPONSE_EXECUTION_POLL_INTERVAL
  value: {{ .Values.responseExecution.pollInterval | quote }}
{{- end }}

{{- /* synapse.migrateEnv is the whole environment of the one-shot migration Job. It is the only workload
       that receives the DDL (owner) credential, and it receives nothing it does not use: no object-store,
       vault, signing, OIDC or API token secret, and not the chart-wide extraEnv, which may carry runtime
       secrets. synapse-migrate needs the owner DSN to migrate, the runtime DSN to grant that role its
       privileges, and the halt-writer DSN to check the three roles apart and grant the halt writer. The
       API opens the halt-writer pool in every posture and the kill switch writes through it with live
       response off too, so the Job grants that role unconditionally. migration.extraEnv is its own
       escape hatch. */ -}}
{{- define "synapse.migrateEnv" -}}
- name: SYNAPSE_ENV
  value: {{ if eq (include "synapse.executionMode" .) "controlPlaneOnly" }}development{{ else }}production{{ end }}
- name: SYNAPSE_DB_DSN
  valueFrom: {secretKeyRef: {name: {{ required "existingSecrets.database.runtime.name is required" .Values.existingSecrets.database.runtime.name }}, key: {{ required "existingSecrets.database.runtime.key is required" .Values.existingSecrets.database.runtime.key }}}}
- name: SYNAPSE_DB_MIGRATION_DSN
  valueFrom: {secretKeyRef: {name: {{ required "existingSecrets.database.migration.name is required" .Values.existingSecrets.database.migration.name }}, key: {{ required "existingSecrets.database.migration.key is required" .Values.existingSecrets.database.migration.key }}}}
- name: SYNAPSE_DB_HALT_WRITER_DSN
  valueFrom: {secretKeyRef: {name: {{ required "existingSecrets.database.haltWriter.name is required" .Values.existingSecrets.database.haltWriter.name }}, key: {{ required "existingSecrets.database.haltWriter.key is required" .Values.existingSecrets.database.haltWriter.key }}}}
{{- if .Values.responseExecution.enabled }}
- name: SYNAPSE_RESPONSE_EXECUTION_ENABLED
  value: "true"
{{- end }}
{{- with .Values.migration.extraEnv }}
{{- toYaml . | nindent 0 }}
{{- end }}
{{- end }}

{{- /* synapse.dbBudgetEnv sets SYNAPSE_DB_MAX_CONNS for one role from its database.maxConns. Callers render
       it only above 0, so 0 leaves the binary default (32). PostgreSQL must admit the sum over every pod of every role:
       api.replicaCount x api.database.maxConns (plus the halt writer's 2 per API pod)
       + worker.replicaCount x worker.database.maxConns + the native execution hosts' own pools. */ -}}
{{- define "synapse.dbBudgetEnv" -}}
- name: SYNAPSE_DB_MAX_CONNS
  value: {{ .maxConns | int | quote }}
{{- end }}

{{- /* synapse.validateTopology refuses role placements the binaries would refuse at startup, so the
       failure is a render error instead of a CrashLoopBackOff after the migration already ran. */ -}}
{{- define "synapse.validateTopology" -}}
{{- $mode := include "synapse.executionMode" . -}}
{{- range .Values.extraEnv -}}
{{- if eq (toString .name) "SYNAPSE_DB_MIGRATION_DSN" -}}
{{- fail "extraEnv must not carry SYNAPSE_DB_MIGRATION_DSN: it reaches the API and the workers, and only the migration Job may hold the owner credential. The Job reads existingSecrets.database.migration" -}}
{{- end -}}
{{- end -}}
{{- if not (has .Values.singletonOwner (list "legacy" "control")) -}}
{{- fail (printf "singletonOwner must be legacy or control, got %q" .Values.singletonOwner) -}}
{{- end -}}
{{- if eq .Values.singletonOwner "control" -}}
{{- if ne $mode "externalNative" -}}
{{- fail (printf "singletonOwner=control needs a control worker and an execution tier. Only execution.mode=externalNative renders both: the control worker here and execution on native hosts. With %s this release renders one worker, so either the control worker or every tool-running worker would be missing" $mode) -}}
{{- end -}}
{{- if not (and (include "synapse.workerRendered" .) (eq .Values.worker.profile "control")) -}}
{{- fail "singletonOwner=control moves the API's periodic work to the control worker: set worker.enabled=true and worker.profile=control. Every other worker profile refuses to start under the control owner" -}}
{{- end -}}
{{- end -}}
{{- end }}
