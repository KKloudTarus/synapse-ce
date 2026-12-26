import { AlertTriangle, ArrowLeft, BarChart01, Check, CheckCircle, ChevronDown, Copy01, File06, GitBranch01 as BranchIcon, Play, Trash01, Upload01 } from '@untitledui/icons'
import { copyText } from '../../lib/clipboard'
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Link, NavLink, Outlet, useLocation, useMatch, useNavigate, useOutletContext, useParams, useSearchParams } from 'react-router-dom'
import { Button, EmptyState, ErrorState, Pill, Spinner, cn } from '../../components/ui'
import { ViewSelect } from '../../components/synapse/ViewSelect'
import { Toggle } from '../../components/base/toggle/toggle'
import { api } from '../../lib/api'
import { useFetch } from '../../hooks'
import type { Project, QualityGate, ScanJob } from '../../lib/types'
import { DocumentPublishingPanel } from '../EngagementDetail/components/DocumentPublishingPanel'

// Roles holding PermOperate, which PUT /projects/{key}/decoration requires (router.go). This only
// disables the control for accounts the server would refuse; the server still decides.
const OPERATE_ROLES = ['admin', 'consultant', 'member']

const PROJECT_VIEWS = [
  ['', 'Overview'],
  ['hotspots', 'Security Hotspots'],
  ['issues', 'Issues'],
  ['source-findings', 'Source findings'],
  ['code', 'Code'],
  ['dependencies', 'Dependencies'],
  ['measures', 'Measures'],
  ['compare', 'Comparison'],
  ['analysis', 'Analysis details'],
  ['activity', 'Activity'],
] as const

export interface ProjectRouteContext {
  projectKey: string
  project: Project
  /** The branch the project views are scoped to (from the ?branch= selector; the project's default branch otherwise). */
  branch: string
  job: ScanJob | null
  isRunning: boolean
  operationError: string | null
  analysisRevision: number
  startAnalysis: () => Promise<void>
  assignGate: (gateKey: string) => Promise<void>
  coverageFile: File | null
  setCoverageFile: (file: File | null) => void
}

export function useProjectRouteContext() {
  return useOutletContext<ProjectRouteContext>()
}

function formatRepoDisplay(value: string): string {
  if (!value) return 'Git'
  try {
    const cleaned = value.replace(/\.git$/i, '').replace(/\/+$/, '')
    const parts = cleaned.split(/[/:]/).filter(Boolean)
    if (parts.length >= 2) {
      return parts.slice(-2).join('/')
    }
    return parts[parts.length - 1] || value
  } catch {
    return value
  }
}

export function CodeQualityProject() {
  const { key = '' } = useParams()
  const view = useMatch('/code-quality/projects/:key/:view')?.params.view ?? ''
  const location = useLocation()
  const startError = (location.state as { analysisStartError?: string } | null)?.analysisStartError
  const [project, setProject] = useState<Project | null | undefined>(undefined)
  const [job, setJob] = useState<ScanJob | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [operationError, setOperationError] = useState<string | null>(startError ?? null)
  const [coverageFile, setCoverageFile] = useState<File | null>(null)
  const [analysisRevision, setAnalysisRevision] = useState(0)
  const [copied, setCopied] = useState(false)
  const [moreActions, setMoreActions] = useState(false)
  const [confirmingDelete, setConfirmingDelete] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const [publishing, setPublishing] = useState(false)
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()
  const { data: branchList } = useFetch(() => api.projectBranches(key), { deps: [key, analysisRevision], enabled: !!key })
  const poll = useRef<ReturnType<typeof setTimeout> | null>(null)
  // A local source binding carries no ref, so its analyses are recorded under an empty branch and
  // the server's branch list holds one entry whose name is "". Inventing 'main' here asked every
  // read for a branch that has no analysis, so a project with a completed analysis and thousands of
  // issues rendered "No completed analysis yet" forever. An empty branch means "whatever the server
  // considers current", which is what the endpoints answer when the parameter is absent.
  const defaultBranch = project?.sourceBinding.ref ?? ''
  const selectedBranch = searchParams.get('branch') ?? defaultBranch
  const branchKinds = useMemo(() => {
    const kinds = new Map<string, 'long_lived' | 'short_lived'>()
    for (const b of branchList ?? []) if (b?.name) kinds.set(b.name, b.kind)
    return kinds
  }, [branchList])
  const branchOptions = useMemo(() => {
    // The unnamed branch of a local binding belongs in the list: dropping it left the selector
    // empty and the only reachable analysis unreachable.
    const set = new Set<string>([defaultBranch])
    for (const b of branchList ?? []) set.add(b?.name ?? '')
    set.add(selectedBranch)
    return [...set]
  }, [branchList, defaultBranch, selectedBranch])
  function selectBranch(value: string) {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        // A pinned analysis, file or item belongs to the branch being left.
        for (const pinned of ['analysis', 'path', 'line', 'finding', 'id']) next.delete(pinned)
        if (value === defaultBranch) next.delete('branch')
        else next.set('branch', value)
        return next
      },
      { replace: true },
    )
  }
  const pollGeneration = useRef<symbol | null>(null)
  const lastTerminalJob = useRef<string | null>(null)

  function copySource(text: string) {
    if (!text) return
    copyText(text).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    }).catch(() => {})
  }

  const isRunning = job?.status === 'running'

  function stopPoll(generation?: symbol) {
    if (generation && pollGeneration.current !== generation) return
    pollGeneration.current = null
    if (poll.current) clearTimeout(poll.current)
    poll.current = null
  }

  function noteTerminalJob(next: ScanJob) {
    const marker = `${next.id}:${next.status}:${next.finishedAt ?? ''}`
    if (lastTerminalJob.current === marker) return false
    lastTerminalJob.current = marker
    return true
  }

  function startPoll(projectKey: string) {
    stopPoll()
    const generation = Symbol()
    pollGeneration.current = generation

    const pollOnce = async () => {
      if (pollGeneration.current !== generation) return
      poll.current = null
      try {
        const next = await api.projectAnalysisStatus(projectKey)
        if (pollGeneration.current !== generation) return
        if (!next) throw new Error('Analysis status is unavailable')
        setJob(next)
        if (next.status === 'running') {
          poll.current = setTimeout(pollOnce, 1500)
          return
        }
        stopPoll(generation)
        if (next.status === 'succeeded') {
          if (noteTerminalJob(next)) setAnalysisRevision((value) => value + 1)
        } else {
          setOperationError(next.error || 'Analysis failed')
        }
      } catch (e) {
        if (pollGeneration.current !== generation) return
        stopPoll(generation)
        setOperationError(e instanceof Error ? e.message : 'Failed to refresh analysis status')
      }
    }

    poll.current = setTimeout(pollOnce, 1500)
  }

  useEffect(() => {
    let live = true
    setProject(undefined)
    setMoreActions(false)
    setConfirmingDelete(false)
    setCoverageFile(null)
    setLoadError(null)
    setOperationError(startError ?? null)
    setJob(null)
    setAnalysisRevision(0)
    lastTerminalJob.current = null
    Promise.all([api.getProject(key), api.projectAnalysisStatus(key)])
      .then(([nextProject, nextJob]) => {
        if (!live) return
        setProject(nextProject)
        setJob(nextJob)
        if (nextJob?.status === 'running') startPoll(key)
        else if (nextJob?.status === 'failed') setOperationError(nextJob.error || 'Analysis failed')
        else if (nextJob) noteTerminalJob(nextJob)
      })
      .catch((e) => {
        if (live) setLoadError(e instanceof Error ? e.message : 'Failed to load project')
      })
    return () => {
      live = false
      stopPoll()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, startError])

  // Why Delete would be refused, carried on the project itself. A project whose analyses sealed
  // evidence is permanent, because the custody chain is append-only; the control says so rather
  // than letting the operator discover it from a 409 after clicking. Absent on an older server,
  // which reads as "nothing known to block it": the server still refuses correctly either way.
  const deletionBlocked = project?.deletionBlocked ?? ''

  const { data: fetchedGates } = useFetch(
    () => api.listQualityGates().catch(() => [] as QualityGate[]),
    { deps: [] },
  )
  const gates = fetchedGates ?? []
  // async so a missing or throwing api.me still resolves to null rather than escaping useFetch.
  const { data: me } = useFetch(async () => {
    try {
      return await api.me()
    } catch {
      return null
    }
  }, { deps: [] })
  const canOperate = OPERATE_ROLES.includes(me?.role ?? '')
  const [savingDecoration, setSavingDecoration] = useState(false)

  if (project && project.key !== key) return <Spinner label="Loading project…" />

  async function assignGate(gateId: string) {
    setOperationError(null)
    try {
      setProject(await api.assignProjectGate(key, gateId))
    } catch (e) {
      setOperationError(e instanceof Error ? e.message : 'Failed to assign quality gate')
    }
  }

  async function setDecoration(enabled: boolean) {
    setOperationError(null)
    setSavingDecoration(true)
    try {
      const next = await api.setProjectDecoration(key, enabled)
      // The user may have moved to another project while the request was in flight.
      setProject((current) => (current && current.key === next.key ? next : current))
    } catch (e) {
      setOperationError(e instanceof Error ? e.message : 'Failed to change PR decoration')
    } finally {
      setSavingDecoration(false)
    }
  }

  async function deleteProject() {
    setOperationError(null)
    setDeleting(true)
    try {
      await api.deleteProject(key)
      navigate('/code-quality', { replace: true })
    } catch (e) {
      setDeleting(false)
      setConfirmingDelete(false)
      setOperationError(e instanceof Error ? e.message : 'Failed to delete project')
    }
  }

  async function startAnalysis() {
    setOperationError(null)
    try {
      const next = await api.startProjectAnalysis(key, coverageFile ?? undefined)
      setCoverageFile(null)
      setJob(next)
      startPoll(key)
    } catch (e) {
      setOperationError(e instanceof Error ? e.message : 'Failed to start analysis')
    }
  }

  if (loadError && project === undefined) {
    return (
      <div className="mx-auto max-w-6xl space-y-3">
        <ErrorState message={loadError} />
        <Link to="/code-quality" className="inline-flex items-center gap-1.5 text-sm text-brand-secondary hover:underline">
          <ArrowLeft className="size-4" aria-hidden="true" /> All projects
        </Link>
      </div>
    )
  }
  if (project === undefined) return <Spinner label="Loading project…" />
  if (!project) return null

  const statusMeta = isRunning
    ? { label: 'Analyzing', icon: BarChart01, tone: 'border-brand/30 bg-brand/10 text-brand-secondary ring-brand/30' }
    : job?.status === 'failed'
    ? { label: 'Failed', icon: AlertTriangle, tone: 'border-critical/35 bg-critical/10 text-critical ring-critical/35' }
    : { label: 'Ready', icon: CheckCircle, tone: 'border-low/30 bg-low/10 text-low ring-low/30' }
  const StatusIcon = statusMeta.icon

  function viewRoute(slug: string) {
    const path = `/code-quality/projects/${encodeURIComponent(key)}${slug ? `/${slug}` : ''}`
    const branch = searchParams.get('branch')
    return branch ? `${path}?${new URLSearchParams({ branch })}` : path
  }

  const context: ProjectRouteContext = {
    projectKey: key,
    project,
    branch: selectedBranch,
    job,
    isRunning,
    operationError,
    analysisRevision,
    startAnalysis,
    assignGate,
    coverageFile,
    setCoverageFile,
  }

  return (
    <div className="mx-auto max-w-[1600px] animate-fade-in space-y-6">
      <Link
        to="/code-quality"
        className="inline-flex items-center gap-1.5 text-sm text-tertiary transition-colors hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/60"
      >
        <ArrowLeft className="size-4" aria-hidden="true" /> All projects
      </Link>
      <header className="@container bg-hero rounded-xl border border-secondary p-4 shadow-xs sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-auto @5xl:flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-2xl font-bold tracking-tight text-primary wrap-anywhere">{project.name}</h1>
              <Pill className={cn('shrink-0 ring-1 ring-inset', statusMeta.tone)}>
                <StatusIcon className="size-3" aria-hidden="true" /> {statusMeta.label}
              </Pill>
              {coverageFile && !moreActions && <Pill className="text-secondary">Coverage attached</Pill>}
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-tertiary">
              <span className="font-mono text-xs wrap-anywhere">{project.key}</span>
              {project.sourceBinding.kind === 'git' && project.sourceBinding.value ? (
                <span className="inline-flex min-w-0 items-center gap-1">
                  <span className="font-mono text-xs text-secondary wrap-anywhere" title={project.sourceBinding.value}>
                    {formatRepoDisplay(project.sourceBinding.value)}
                  </span>
                  <button
                    type="button"
                    onClick={() => copySource(project.sourceBinding.value)}
                    className="inline-flex size-8 shrink-0 items-center justify-center rounded text-tertiary transition-colors hover:bg-secondary hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/60"
                    title={copied ? 'Copied Git URL!' : `Copy: ${project.sourceBinding.value}`}
                    aria-label="Copy Git URL"
                  >
                    {copied ? (
                      <Check className="size-3 text-low" aria-hidden="true" />
                    ) : (
                      <Copy01 className="size-3" aria-hidden="true" />
                    )}
                  </button>
                </span>
              ) : (
                <span className="capitalize">{project.sourceBinding.kind}</span>
              )}
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <span className="inline-flex min-w-0 max-w-full items-center gap-1">
                <BranchIcon className="size-3.5 shrink-0 text-tertiary" aria-hidden="true" />
                <select
                  aria-label="Branch"
                  value={selectedBranch}
                  onChange={(event) => selectBranch(event.target.value)}
                  className="h-9 min-w-0 rounded-md border border-secondary bg-primary px-2 font-mono text-xs text-primary focus:outline-none focus:ring-2 focus:ring-brand/60"
                >
                  {branchOptions.map((b) => (
                    <option key={b} value={b}>
                      {b || 'no branch'}
                      {b === defaultBranch ? ' (default)' : branchKinds.get(b) === 'short_lived' ? ' · short-lived' : ''}
                    </option>
                  ))}
                </select>
              </span>
              <select
                aria-label="Quality gate"
                value={project.gateId}
                disabled={isRunning}
                onChange={(event) => assignGate(event.target.value)}
                className="h-9 min-w-0 max-w-full rounded-md border border-secondary bg-primary px-2 text-xs text-primary focus:outline-none focus:ring-2 focus:ring-brand/60"
              >
                <option value="">Synapse way</option>
                {gates.map((gate) => (
                  <option key={gate.key} value={gate.key}>{gate.name}</option>
                ))}
              </select>
              {/* Decoration writes the gate result back to the forge PR/MR (status, check, comment).
                  It is off by default, so no project writes outward until someone turns it on here. */}
              <span
                title={canOperate
                  ? 'Post the quality gate result to the pull or merge request when an analysis is for one'
                  : 'Changing PR decoration needs the operate permission'}
              >
                <Toggle
                  size="sm"
                  label="PR decoration"
                  isSelected={project.decoratePullRequests}
                  isDisabled={!canOperate || savingDecoration}
                  onChange={setDecoration}
                />
              </span>
            </div>
          </div>

          <div className="grid w-full gap-2 @xs:grid-cols-2 @lg:flex @lg:w-auto @lg:flex-wrap">
            <Button className="min-h-10" loading={isRunning} disabled={isRunning} onClick={startAnalysis}>
              <Play className="size-4" aria-hidden="true" /> Run analysis
            </Button>
            <Button variant="secondary" className="min-h-10" aria-expanded={publishing} onClick={() => setPublishing((visible) => !visible)}>
              <File06 className="size-4" aria-hidden="true" /> {publishing ? 'Hide publishing' : 'Publish report'}
            </Button>
            <Button
              variant="ghost"
              className="min-h-10 @xs:col-span-2"
              aria-expanded={moreActions}
              aria-controls="project-actions"
              onClick={() => {
                setMoreActions(!moreActions)
                setConfirmingDelete(false)
              }}
            >
              More actions <ChevronDown className={cn('size-4', moreActions && 'rotate-180')} aria-hidden="true" />
            </Button>
          </div>
        </div>
        <div id="project-actions" hidden={!moreActions} className="mt-3 border-t border-secondary pt-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <label className={cn('inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-secondary bg-primary px-3 text-sm text-primary focus-within:ring-2 focus-within:ring-brand/60', isRunning ? 'cursor-not-allowed opacity-50' : 'cursor-pointer')}>
              <Upload01 className="size-4 shrink-0" aria-hidden="true" />
              <span className="wrap-anywhere">{coverageFile ? coverageFile.name : 'Add coverage report'}</span>
              <input aria-label="Coverage report (optional)" className="sr-only" type="file" accept=".info,.lcov,.xml,text/plain,application/xml,text/xml" disabled={isRunning} onChange={(event) => setCoverageFile(event.target.files?.[0] ?? null)} />
            </label>
            {confirmingDelete ? (
              <div className="inline-flex flex-wrap items-center gap-2 rounded-lg border border-error/40 bg-error-primary/10 p-2">
                <span className="text-xs text-error-primary wrap-anywhere">Delete {project.key} and its analyses?</span>
                <Button variant="danger" loading={deleting} disabled={deleting || isRunning || deletionBlocked !== ''} onClick={deleteProject}>
                  Delete
                </Button>
                <Button variant="secondary" autoFocus disabled={deleting} onClick={() => setConfirmingDelete(false)}>
                  Cancel
                </Button>
              </div>
            ) : (
              <Button
                variant="secondary"
                disabled={isRunning || deletionBlocked !== ''}
                // title is unreliable on a disabled control, so the reason is also the accessible
                // name: a keyboard or screen-reader user learns why the action is unavailable
                // instead of meeting a button that reports only "Delete".
                title={isRunning ? 'Wait for the running analysis to finish' : deletionBlocked || 'Delete this project'}
                aria-label={deletionBlocked !== '' ? `Delete. ${deletionBlocked}` : undefined}
                onClick={() => setConfirmingDelete(true)}
              >
                <Trash01 className="size-4" aria-hidden="true" /> Delete
              </Button>
            )}
          </div>
        </div>
        {isRunning && (
          <div className="mt-4">
            <div className="mb-1.5 flex items-center justify-between text-xs">
              <span className="capitalize text-primary">{job.stage || 'starting'}…</span>
              <span className="font-mono tabular-nums text-tertiary">{job.progress}%</span>
            </div>
            <div className="h-1.5 overflow-hidden rounded-full bg-secondary">
              <div className="h-full rounded-full bg-brand transition-[width] duration-500" style={{ width: `${Math.max(3, job.progress)}%` }} />
            </div>
          </div>
        )}
      </header>
      {publishing ? <DocumentPublishingPanel project={{ id: project.id, key: project.key }} /> : null}
      <nav className="@container" aria-label="Project views">
        <ViewSelect label="Project view" value={view} onChange={(slug) => navigate(viewRoute(slug))}>
          {PROJECT_VIEWS.map(([slug, label]) => <option key={slug} value={slug}>{label}</option>)}
        </ViewSelect>
        <div className="hidden flex-wrap gap-x-4 border-b border-secondary @5xl:flex">
          {PROJECT_VIEWS.map(([slug, label]) => (
            <NavLink
              key={slug}
              to={viewRoute(slug)}
              end={!slug}
              className={({ isActive }) => cn(
                'border-b-2 px-1 py-2 text-sm font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/60',
                isActive ? 'border-brand text-primary' : 'border-transparent text-tertiary hover:text-primary',
              )}
            >
              {label}
            </NavLink>
          ))}
        </div>
      </nav>
      {operationError && <div className="mb-6"><ErrorState message={operationError} /></div>}
      {/* Keyed on the branch so no page keeps rows, pages or drafts of the branch before it. */}
      <Outlet key={selectedBranch} context={context} />
    </div>
  )
}

/** States that a page covers the whole project, so its numbers are not read as those of the chosen branch. */
export function ProjectScopeNote({ branch, children }: { branch: string; children: ReactNode }) {
  if (!branch) return null
  return (
    <p role="note" className="rounded-lg border border-secondary bg-secondary/50 px-4 py-2.5 text-sm text-secondary wrap-anywhere">
      {children} It is not limited to <span className="font-mono text-primary">{branch}</span>.
    </p>
  )
}

export function ProjectRouteEmpty({ running }: { running: boolean }) {
  return (
    <EmptyState
      icon={running ? BarChart01 : BarChart01}
      title={running ? 'Analysis in progress' : 'No completed analysis yet'}
      hint={running ? 'The Overview will appear after the first successful analysis completes.' : 'Run an analysis to see the Quality Gate verdict and code-quality metrics.'}
    />
  )
}
