import { Menu01 } from '@untitledui/icons'
import { lazy, Suspense, useEffect, useState, type ReactNode } from 'react'
import { Link, Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom'
import { AuthProvider, useAuth } from './auth/AuthContext'
import { ErrorBoundary } from './components/layout/ErrorBoundary'
import { LoadingFallback } from './components/layout/LoadingFallback'
import { NotificationBell } from './components/layout/NotificationBell'
import { MobileSidebar, Sidebar } from './components/layout/Sidebar'
import { ToastProvider } from './components/synapse/Toast'
import { VulnerabilityExposureNotifier } from './components/synapse/VulnerabilityExposureNotifier'
import { Connect } from './pages/Connect'
import { NotFound } from './pages/NotFound'
import type { CurrentUser } from './lib/types'

// --- Lazy-loaded page components ---
const SetupPreview = import.meta.env.VITE_PLAYGROUND === '1' ? lazy(() => import('./playground/setup/SetupPreview').then(m => ({ default: m.SetupPreview }))) : null
const DemoEntry = import.meta.env.VITE_PLAYGROUND === '1'
  ? lazy(() => import('./playground/DemoEntry').then(m => ({ default: m.DemoEntry })))
  : null
const Dashboard = lazy(() => import('./pages/Dashboard/DashboardPage').then(m => ({ default: m.DashboardPage })))
const Engagements = lazy(() => import('./pages/Engagements/EngagementsPage').then(m => ({ default: m.EngagementsPage })))
const AssessmentCycles = lazy(() => import('./pages/AssessmentCycles/AssessmentCyclesPage').then(m => ({ default: m.AssessmentCyclesPage })))
const AssessmentCycleDetail = lazy(() => import('./pages/AssessmentCycles/AssessmentCycleDetailPage').then(m => ({ default: m.AssessmentCycleDetailPage })))
const NewEngagement = lazy(() => import('./pages/Engagements/NewEngagementPage').then(m => ({ default: m.NewEngagementPage })))
const EngagementDetail = lazy(() => import('./pages/EngagementDetail').then(m => ({ default: m.EngagementDetail })))
const Assets = lazy(() => import('./pages/Assets/Assets').then(m => ({ default: m.Assets })))
const AssetDetail = lazy(() => import('./pages/Assets/AssetDetail').then(m => ({ default: m.AssetDetail })))
const AssetOverview = lazy(() => import('./pages/Assets/AssetDetail').then(m => ({ default: m.AssetOverview })))
const AssetComponents = lazy(() => import('./pages/Assets/AssetDetail').then(m => ({ default: m.AssetComponents })))
const AssetEngagements = lazy(() => import('./pages/Assets/AssetDetail').then(m => ({ default: m.AssetEngagements })))
const AssetFindings = lazy(() => import('./pages/Assets/AssetDetail').then(m => ({ default: m.AssetFindings })))
const AssetCoverageView = lazy(() => import('./pages/Assets/AssetDetail').then(m => ({ default: m.AssetCoverageView })))
const AssetHistory = lazy(() => import('./pages/Assets/AssetDetail').then(m => ({ default: m.AssetHistory })))
const CodeQualityProjects = lazy(() => import('./pages/CodeQuality/CodeQualityProjects').then(m => ({ default: m.CodeQualityProjects })))
const CodeQualityProject = lazy(() => import('./pages/CodeQuality/CodeQualityProject').then(m => ({ default: m.CodeQualityProject })))
const ProjectSourceFindings = lazy(() => import('./pages/CodeQuality/ProjectSourceFindings').then(m => ({ default: m.ProjectSourceFindings })))
const QualityGates = lazy(() => import('./pages/CodeQuality/QualityGates').then(m => ({ default: m.QualityGates })))
const QualityProfiles = lazy(() => import('./pages/CodeQuality/QualityProfiles').then(m => ({ default: m.QualityProfiles })))
const FleetCoverage = lazy(() => import('./pages/Fleet/FleetCoverage').then(m => ({ default: m.FleetCoverage })))
const Incidents = lazy(() => import('./pages/Fleet/Incidents').then(m => ({ default: m.Incidents })))
const Hosts = lazy(() => import('./pages/Fleet/Hosts').then(m => ({ default: m.Hosts })))
const CoverageWindows = lazy(() => import('./pages/Fleet/CoverageWindows').then(m => ({ default: m.CoverageWindows })))
const Workloads = lazy(() => import('./pages/Fleet/Workloads').then(m => ({ default: m.Workloads })))
const HostDetail = lazy(() => import('./pages/Fleet/HostDetail').then(m => ({ default: m.HostDetail })))
const FleetAgents = lazy(() => import('./pages/Fleet/FleetAgents').then(m => ({ default: m.FleetAgents })))
const AssetGraph = lazy(() => import('./pages/Fleet/AssetGraph').then(m => ({ default: m.AssetGraph })))
const IncidentDetail = lazy(() => import('./pages/Fleet/IncidentDetail').then(m => ({ default: m.IncidentDetail })))
const Rules = lazy(() => import('./pages/Rules/index'))
const RuleDetail = lazy(() => import('./pages/Rules/RuleDetail'))
const Audit = lazy(() => import('./pages/Settings/Audit').then(m => ({ default: m.Audit })))
const Settings = lazy(() => import('./pages/Settings/Settings').then(m => ({ default: m.Settings })))
const Authentication = lazy(() => import('./pages/Authentication'))
const Profile = lazy(() => import('./pages/Profile/ProfilePage').then(m => ({ default: m.ProfilePage })))
const Inbox = lazy(() => import('./pages/Inbox/InboxPage').then(m => ({ default: m.InboxPage })))
const SettingsConfig = lazy(() => import('./pages/Settings/SettingsConfig').then(m => ({ default: m.SettingsConfig })))
const Integrations = lazy(() => import('./pages/Settings/Integrations').then(m => ({ default: m.Integrations })))
const IntegrationsHub = lazy(() => import('./pages/Settings/IntegrationsHub').then(m => ({ default: m.IntegrationsHub })))
const TicketProviderSettings = lazy(() => import('./pages/Settings/TicketProviderSettings').then(m => ({ default: m.TicketProviderSettings })))
const JiraSettings = lazy(() => import('./pages/Settings/JiraSettings').then(m => ({ default: m.JiraSettings })))
const Connectors = lazy(() => import('./pages/Settings/Connectors').then(m => ({ default: m.Connectors })))
const TelemetryPrivacy = lazy(() => import('./pages/Settings/TelemetryPrivacy').then(m => ({ default: m.TelemetryPrivacy })))
const ResponseOps = lazy(() => import('./pages/BlueTeam/ResponseOps').then(m => ({ default: m.ResponseOps })))

const AssessmentRelationships = lazy(() => import('./pages/Settings/AssessmentRelationships').then(m => ({ default: m.AssessmentRelationships })))
const AITriageReviews = lazy(() => import('./pages/AITriage/AITriageReviews').then(m => ({ default: m.AITriageReviews })))
const AITriageObservability = lazy(() => import('./pages/AITriage/AITriageObservability').then(m => ({ default: m.AITriageObservability })))
const VulnerabilityIntelligence = lazy(() => import('./pages/VulnerabilityIntelligence').then(m => ({ default: m.VulnerabilityIntelligence })))
const VulnerabilityAdvisoryPage = lazy(() => import('./pages/VulnerabilityIntelligence/VulnIntelAdvisories').then(m => ({ default: m.VulnerabilityAdvisoryPage })))
const Team = lazy(() => import('./pages/Settings/Team').then(m => ({ default: m.Team })))
const SLAPolicy = lazy(() => import('./pages/Settings/SLAPolicy').then(m => ({ default: m.SLAPolicy })))
const OffensivePolicy = lazy(() => import('./pages/Settings/OffensivePolicy').then(m => ({ default: m.OffensivePolicy })))
const Alerting = lazy(() => import('./pages/Settings/Alerting').then(m => ({ default: m.Alerting })))
const NotificationEmail = lazy(() => import('./pages/Settings/NotificationEmail').then(m => ({ default: m.NotificationEmail })))
const TemplateLibrary = lazy(() => import('./pages/Settings/Templates/TemplateLibrary').then(m => ({ default: m.TemplateLibrary })))
const TemplateEditor = lazy(() => import('./pages/Settings/Templates/TemplateEditor').then(m => ({ default: m.TemplateEditor })))
const SIEM = lazy(() => import('./pages/Settings/SIEM').then(m => ({ default: m.SIEM })))
const RegionalSettings = lazy(() => import('./pages/Settings/RegionalSettings').then(m => ({ default: m.RegionalSettings })))
const OwnershipInbox = lazy(() => import('./pages/Ownership/OwnershipInbox').then(m => ({ default: m.OwnershipInbox })))
const OwnershipSettings = lazy(() => import('./pages/Ownership/OwnershipSettings').then(m => ({ default: m.OwnershipSettings })))
const AssigneeReview = lazy(() => import('./pages/Settings/AssigneeReview').then(m => ({ default: m.AssigneeReview })))
const ProjectOverviewPage = lazy(() => import('./pages/CodeQuality/ProjectOverviewPage').then(m => ({ default: m.ProjectOverviewPage })))
const ProjectAnalysisPage = lazy(() => import('./pages/CodeQuality/ProjectAnalysisPage').then(m => ({ default: m.ProjectAnalysisPage })))
const ProjectActivityPage = lazy(() => import('./pages/CodeQuality/ProjectActivityPage').then(m => ({ default: m.ProjectActivityPage })))
const SecurityHotspotsPage = lazy(() => import('./pages/CodeQuality/SecurityHotspots').then(m => ({ default: m.SecurityHotspotsPage })))
const ProjectIssuesPage = lazy(() => import('./pages/CodeQuality/ProjectIssues').then(m => ({ default: m.ProjectIssuesPage })))
const ProjectMeasuresPage = lazy(() => import('./pages/CodeQuality/ProjectMeasuresPage').then(m => ({ default: m.ProjectMeasuresPage })))
const ProjectCodePage = lazy(() => import('./pages/CodeQuality/ProjectCodePage').then(m => ({ default: m.ProjectCodePage })))
const ProjectDependencyGraphPage = lazy(() => import('./pages/CodeQuality/ProjectDependencyGraphPage').then(m => ({ default: m.ProjectDependencyGraphPage })))
const ProjectComparisonPage = lazy(() => import('./pages/CodeQuality/ProjectComparisonPage').then(m => ({ default: m.ProjectComparisonPage })))

export default function App() {
  return (
    <AuthProvider>
      <ToastProvider>
        <Gate />
      </ToastProvider>
    </AuthProvider>
  )
}

function Gate() {
  const { phase, currentUser, error, errorRequestId, logout } = useAuth()
  if (phase !== 'ready') return <Connect />
  if (currentUser?.credentialKind === 'break_glass') return <RecoveryConsole currentUser={currentUser} error={error} errorRequestId={errorRequestId} onSignOut={() => void logout()} />
  return (
    <Routes>
      {DemoEntry && <Route path="demo" element={<Suspense fallback={<LoadingFallback />}><DemoEntry /></Suspense>} />}
      <Route element={<Shell />}>
        {SetupPreview && <Route path="demo/setup/:kind" element={<Suspense fallback={<LoadingFallback />}><SetupPreview /></Suspense>} />}
        <Route index element={<Navigate to={import.meta.env.VITE_PLAYGROUND === '1' ? '/demo' : '/dashboard'} replace />} />
        <Route path="dashboard" element={<Dashboard />} />
        <Route path="engagements" element={<Engagements />} />
        <Route path="assessment-cycles" element={<AssessmentLifecycleRoute><AssessmentCycles /></AssessmentLifecycleRoute>} />
        <Route path="assessment-cycles/:cycleId" element={<AssessmentLifecycleRoute><AssessmentCycleDetail /></AssessmentLifecycleRoute>} />
        <Route path="engagements/new" element={<NewEngagement />} />
        <Route path="engagements/:id" element={<EngagementDetail />} />
        <Route path="engagements/:id/:tabSlug" element={<EngagementDetail />} />
        <Route path="assets" element={<Assets />} />
        <Route path="assets/:key" element={<AssetDetail />}>
          <Route index element={<AssetOverview />} />
          <Route path="components" element={<AssetComponents />} />
          <Route path="engagements" element={<AssetEngagements />} />
          <Route path="findings" element={<AssetFindings />} />
          <Route path="coverage" element={<AssetCoverageView />} />
          <Route path="history" element={<AssetHistory />} />
        </Route>
        <Route path="code-quality" element={<CodeQualityProjects />} />
        <Route path="code-quality/gates" element={<QualityGates />} />
        <Route path="code-quality/profiles" element={<QualityProfiles />} />
        <Route path="code-quality/projects/:key" element={<CodeQualityProject />}>
          <Route index element={<ProjectOverviewPage />} />
          <Route path="hotspots" element={<SecurityHotspotsPage />} />
          <Route path="issues" element={<ProjectIssuesPage />} />
          <Route path="source-findings" element={<ProjectSourceFindings />} />
          <Route path="code" element={<ProjectCodePage />} />
          <Route path="dependencies" element={<ProjectDependencyGraphPage />} />
          <Route path="measures" element={<ProjectMeasuresPage />} />
          <Route path="compare" element={<ProjectComparisonPage />} />
          <Route path="analysis" element={<ProjectAnalysisPage />} />
          <Route path="activity" element={<ProjectActivityPage />} />
        </Route>
        <Route path="fleet" element={<FleetCoverage />} />
        <Route path="fleet/agents" element={<FleetAgents />} />
        <Route path="fleet/hosts" element={<Hosts />} />
        <Route path="fleet/coverage-windows" element={<CoverageWindows />} />
        <Route path="fleet/workloads" element={<Workloads />} />
        <Route path="fleet/asset-graph" element={<AssetGraph />} />
        <Route path="fleet/hosts/:id" element={<HostDetail />} />
        <Route path="fleet/incidents" element={<Incidents />} />
        <Route path="blueteam/response" element={<ResponseOps />} />
        <Route path="fleet/incidents/:id" element={<IncidentDetail />} />
        <Route path="rules" element={<Rules />} />
        <Route path="rules/:key" element={<RuleDetail />} />
        <Route path="ownership" element={<OwnershipInbox />} />
        <Route path="profile" element={<Profile />} />
        <Route path="inbox" element={<Inbox />} />
        <Route path="settings" element={<Settings />}>
          <Route index element={<Audit />} />
          <Route path="team" element={<Team />} />
          <Route path="integrations" element={<IntegrationsHub />} />
          <Route path="integrations/ci" element={<Integrations />} />
          <Route path="integrations/jira" element={<JiraSettings />} />
          <Route path="integrations/tickets" element={<TicketProviderSettings />} />
          <Route path="connectors" element={<Connectors />} />
          <Route path="privacy" element={<TelemetryPrivacy />} />

          <Route path="relationships" element={<AssessmentRelationships />} />
          <Route path="config" element={<SettingsConfig />} />
          <Route path="authentication" element={<EnterpriseAuthenticationRoute />} />
          <Route path="sla" element={<SLAPolicy />} />
          <Route path="offensive-policy" element={<OffensivePolicy />} />
          <Route path="alerting" element={<Alerting />} />
          <Route path="email" element={<NotificationEmail />} />
          <Route path="templates" element={<TemplateLibrary />} />
          <Route path="templates/new" element={<TemplateEditor />} />
          <Route path="templates/:id" element={<TemplateEditor />} />
          <Route path="siem" element={<SIEM />} />
          <Route path="regional" element={<RegionalSettings />} />
          <Route path="ownership" element={<OwnershipSettings />} />
          <Route path="assignee-review" element={<AssigneeReview />} />
        </Route>
        <Route path="audit" element={<Navigate to="/settings" replace />} />
        <Route path="team" element={<Navigate to="/settings/team" replace />} />
        <Route path="ai-triage/reviews" element={<AITriageReviews />} />
        <Route path="ai-triage/observability" element={<AITriageObservability />} />
        <Route path="vulnerability-intelligence" element={<VulnerabilityIntelligence />} />
        <Route path="vulnerability-intelligence/advisories/:advisoryId" element={<VulnerabilityAdvisoryPage />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  )
}

function RecoveryConsole({ currentUser, error, errorRequestId, onSignOut }: { currentUser: CurrentUser; error: string | null; errorRequestId: string | null; onSignOut: () => void }) {
  return (
    <main className="min-h-screen bg-secondary p-4 sm:p-6 xl:p-8">
      <section aria-labelledby="recovery-console-heading" className="mx-auto max-w-6xl">
        <div role="alert" className="mb-6 rounded-lg border border-warning-primary bg-warning-primary p-4 text-sm text-warning-primary">
          <p className="font-semibold">Recovery access is active.</p>
          <p className="mt-1">Only authentication recovery controls are available in this session.</p>
        </div>
        {error ? <div role="alert" className="mb-6 rounded-lg border border-error-primary bg-error-primary p-4 text-sm text-error-primary">
          <p>{error}</p>
          {errorRequestId ? <p className="mt-1">Request ID: {errorRequestId}</p> : null}
        </div> : null}
        <div className="mb-6 flex items-center justify-between gap-4">
          <div>
            <h1 id="recovery-console-heading" className="text-2xl font-bold text-primary">Recovery console</h1>
            <p className="mt-1 text-sm text-secondary">{currentUser.name || 'Recovery operator'}{currentUser.tenantId ? ` · ${currentUser.tenantId}` : ''}</p>
          </div>
          <button type="button" onClick={onSignOut} className="rounded border border-secondary px-3 py-2 text-sm font-semibold text-primary hover:bg-primary_hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand">Sign out</button>
        </div>
        <Suspense fallback={<LoadingFallback />}><Authentication enabled /></Suspense>
      </section>
    </main>
  )
}

function AssessmentLifecycleRoute({ children }: { children: ReactNode }) {
  const { currentUser } = useAuth()
  if (currentUser?.features?.assessmentLifecycleUIDefault !== true) return <Navigate to="/engagements" replace />
  return children
}

function EnterpriseAuthenticationRoute() {
  const { currentUser } = useAuth()
  return <Authentication enabled={currentUser?.features?.enterpriseIdentity === true} />
}

function Shell() {
  const { error } = useAuth()
  const [menuOpen, setMenuOpen] = useState(false)
  const location = useLocation()
  useEffect(() => {
    // A keyboard can shrink the viewport after the browser has already focused the field.
    const viewport = window.visualViewport
    const target = viewport ?? window
    let height = viewport?.height ?? window.innerHeight
    function revealField() {
      const previous = height
      height = viewport?.height ?? window.innerHeight
      const field = document.activeElement
      if (height >= previous || (viewport && viewport.scale !== 1) || !field?.matches('#main-content :is(input, textarea, [contenteditable="true"])')) return
      const bottom = field.getBoundingClientRect().bottom - (viewport?.offsetTop ?? 0)
      if (bottom > height && bottom <= previous) field.scrollIntoView({ block: 'nearest', inline: 'nearest' })
    }
    target.addEventListener('resize', revealField)
    return () => target.removeEventListener('resize', revealField)
  }, [])
  return (
    <div className="relative grid h-dvh grid-cols-1 grid-rows-1 overflow-hidden bg-primary md:grid-cols-[auto_minmax(0,1fr)]">
      <VulnerabilityExposureNotifier />
      <a
        href="#main-content"
        onClick={(e) => {
          // The shell scrolls inside <main>, so move focus explicitly instead of
          // relying on a fragment navigation the router would swallow.
          e.preventDefault()
          const main = document.getElementById('main-content')
          main?.focus()
          main?.scrollTo({ top: 0 })
        }}
        className="sr-only z-[110] rounded-lg bg-brand-solid px-4 py-2 text-sm font-semibold text-primary_on-brand shadow-lg focus:not-sr-only focus:absolute focus:left-4 focus:top-4"
      >
        Skip to main content
      </a>
      <Sidebar />
      <MobileSidebar open={menuOpen} onClose={() => setMenuOpen(false)} />
      <div className="flex min-h-0 min-w-0 flex-col bg-primary md:pt-4">
        {/* Mobile hamburger only */}
        <div className="flex h-14 shrink-0 items-center justify-between px-4 md:justify-end">
          <button
            type="button"
            onClick={() => setMenuOpen(true)}
            aria-label="Open menu"
            className="inline-flex min-h-11 min-w-11 items-center justify-center rounded-lg text-secondary transition-colors hover:bg-primary_hover hover:text-primary focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand md:hidden"
          >
            <Menu01 className="size-5" />
          </button>
          <NotificationBell />
        </div>
        <main
          id="main-content"
          tabIndex={-1}
          className="relative min-h-0 flex-1 overflow-auto overscroll-y-contain bg-secondary p-4 sm:p-6 xl:p-8 outline-none md:rounded-tl-[40px] md:border-t md:border-l md:border-secondary md:shadow-md"
        >
          {error && <div role="alert" className="mb-6 space-y-2 rounded-lg border border-error-primary bg-error-primary p-4 text-sm text-error-primary">
            <p>{error}</p>
            <Link to="/profile" className="inline-block rounded font-semibold underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand">Review sign-in</Link>
          </div>}
          <ErrorBoundary key={location.pathname}>
            <Suspense fallback={<LoadingFallback />}>
              <Outlet />
            </Suspense>
          </ErrorBoundary>
        </main>
      </div>
    </div>
  )
}
