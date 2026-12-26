import { useEffect, useMemo, useRef, useState, type FC } from 'react'
import { Link, Navigate, useNavigate, useSearchParams } from 'react-router-dom'
import {
  Plus,
  Upload01,
  Target01,
  Activity,
  CheckCircle,
  LayersThree01,
} from '@untitledui/icons'
import { api } from '../../lib/api'
import { useFetch } from '../../hooks'
import { EngagementStatCard } from './components/EngagementStatCard'
import { MetricStrip } from '@/components/synapse/Metric'
import { EngagementFilterBar } from './components/EngagementFilterBar'
import { EngagementTable } from './components/EngagementTable'
import { PageError } from '../../components/synapse/PageError'
import { Button } from '@/components/base/buttons/button'
import { ConfirmDialog } from '../../components/synapse/ConfirmDialog'
import { useToast } from '../../components/synapse/Toast'
import { isTerminalStatus } from '../EngagementDetail/SettingsTab'
import type { Engagement } from '../../lib/types'
import type { EngagementStatusFilter, SortDirection, SortField } from './types'

const emptyList: Engagement[] = []
const emptyNames: Record<string, string> = {}

export const EngagementsPage: FC = () => {
  const [searchParams, setSearchParams] = useSearchParams()
  const navigate = useNavigate()
  const fileRef = useRef<HTMLInputElement>(null)

  // URL state sync
  const queryParam = searchParams.get('q') || ''
  const statusParam = (searchParams.get('status') as EngagementStatusFilter) || 'All'
  const scopeParam = searchParams.get('scope') || 'All'
  const pageParam = parseInt(searchParams.get('page') || '1', 10)
  const pageSizeParam = parseInt(searchParams.get('pageSize') || '20', 10)
  const sortParam = (searchParams.get('sort') as SortField) || 'lastScanDate'
  const dirParam = (searchParams.get('dir') as SortDirection) || 'desc'

  const [search, setSearch] = useState(queryParam)
  const [status, setStatus] = useState<EngagementStatusFilter>(statusParam)
  const [scope, setScope] = useState<string>(scopeParam)
  const [page, setPage] = useState(isNaN(pageParam) || pageParam < 1 ? 1 : pageParam)
  const [pageSize, setPageSize] = useState(isNaN(pageSizeParam) ? 20 : pageSizeParam)
  const [sortField, setSortField] = useState<SortField>(sortParam)
  const [sortDirection, setSortDirection] = useState<SortDirection>(dirParam)
  const [pendingTransition, setPendingTransition] = useState<{ id: string; status: string; name: string } | null>(null)
  const [transitionBusy, setTransitionBusy] = useState(false)
  const [transitionErr, setTransitionErr] = useState<string | null>(null)
  const { notify } = useToast()

  const [importing, setImporting] = useState(false)
  const [importErr, setImportErr] = useState<string | null>(null)
  const [refreshKey, setRefreshKey] = useState(0)

  const { data, error, loading, refetch } = useFetch(
    () => api.listEngagements(),
    { deps: [refreshKey], keepPreviousData: true },
  )
  // Scan polling should neither refetch asset metadata nor wait for it.
  const { data: names } = useFetch(async () => {
    const assets = await api.listBusinessAssets('limit=200')
    return Object.fromEntries(assets.items.map((asset) => [asset.id, asset.name]))
  }, { deps: [refreshKey], keepPreviousData: true })

  const rawList = data ?? emptyList
  const assetNames = names ?? emptyNames
  const [refreshError, setRefreshError] = useState<string | null>(null)
  useEffect(() => {
    if (!loading) setRefreshError(data ? error : null)
  }, [data, loading, error])
  const hasRunningScan = rawList.some((engagement) => engagement.lastScanStatus === 'running')
  useEffect(() => {
    if (!hasRunningScan || loading) return
    const timer = setInterval(refetch, 3000)
    return () => clearInterval(timer)
  }, [hasRunningScan, loading, refetch])

  // A failed request with nothing loaded yet says nothing about how many engagements exist, so
  // the page must not render zero totals or the empty state for it. A failed refresh keeps the
  // list that last loaded and says it may be out of date.
  const firstLoadFailed = error !== null && data === null

  // Stat metrics (unfiltered)
  const totalCount = rawList.length
  const activeCount = rawList.filter((e) => e.status.toLowerCase() === 'active').length
  const completedCount = rawList.filter((e) => e.status.toLowerCase() === 'completed').length
  const unassignedCount = rawList.filter((e) => !e.businessAssetId).length

  // Filter & Search
  const filteredList = useMemo(() => {
    return rawList.filter((engagement) => {
      // Status filter
      if (status !== 'All' && engagement.status.toLowerCase() !== status.toLowerCase()) {
        return false
      }
      // Scope filter
      if (scope !== 'All') {
        const hasScope = engagement.inScope?.some((s) => {
          const k = s.kind.toLowerCase()
          if (scope === 'repo') return k === 'repo' || k === 'git_repo' || k === 'git'
          return k === scope.toLowerCase()
        })
        if (!hasScope) return false
      }
      // Query filter
      if (search.trim()) {
        const q = search.trim().toLowerCase()
        const nameMatch = engagement.name?.toLowerCase().includes(q)
        const idMatch = engagement.id?.toLowerCase().includes(q)
        const clientMatch = engagement.client?.toLowerCase().includes(q)
        const assetMatch = engagement.businessAssetId && assetNames[engagement.businessAssetId]?.toLowerCase().includes(q)
        const scopeMatch = engagement.inScope?.some((s) => s.value.toLowerCase().includes(q))
        if (!nameMatch && !idMatch && !clientMatch && !assetMatch && !scopeMatch) {
          return false
        }
      }
      return true
    })
  }, [rawList, status, scope, search, assetNames])

  // Sorting
  const sortedList = useMemo(() => {
    return [...filteredList].sort((a, b) => {
      let valA: any = ''
      let valB: any = ''

      if (sortField === 'name') {
        valA = (a.name || '').toLowerCase()
        valB = (b.name || '').toLowerCase()
      } else if (sortField === 'repository') {
        valA = (a.inScope[0]?.value || '').toLowerCase()
        valB = (b.inScope[0]?.value || '').toLowerCase()
      } else if (sortField === 'status') {
        valA = (a.status || '').toLowerCase()
        valB = (b.status || '').toLowerCase()
      } else if (sortField === 'findings') {
        valA = a.findingsCount?.total ?? 0
        valB = b.findingsCount?.total ?? 0
      } else {
        // lastScanDate or createdAt
        valA = new Date(a.lastScanDate || a.createdAt || 0).getTime()
        valB = new Date(b.lastScanDate || b.createdAt || 0).getTime()
      }

      if (valA < valB) return sortDirection === 'asc' ? -1 : 1
      if (valA > valB) return sortDirection === 'asc' ? 1 : -1
      return 0
    })
  }, [filteredList, sortField, sortDirection])

  // Pagination slice
  const paginatedList = useMemo(() => {
    const start = (page - 1) * pageSize
    return sortedList.slice(start, start + pageSize)
  }, [sortedList, page, pageSize])

  // Helper to update URL params
  const updateQueryParams = (newParams: Record<string, string | number | undefined>) => {
    setSearchParams(
      (prev) => {
        const updated = new URLSearchParams(prev)
        Object.entries(newParams).forEach(([key, val]) => {
          if (val === undefined || val === '' || val === 'All') {
            updated.delete(key)
          } else {
            updated.set(key, String(val))
          }
        })
        return updated
      },
      { replace: true },
    )
  }

  const handleSearchChange = (newSearch: string) => {
    setSearch(newSearch)
    setPage(1)
    updateQueryParams({ q: newSearch, page: 1 })
  }

  const handleStatusChange = (newStatus: EngagementStatusFilter) => {
    setStatus(newStatus)
    setPage(1)
    updateQueryParams({ status: newStatus, page: 1 })
  }

  const handleScopeChange = (newScope: string) => {
    setScope(newScope)
    setPage(1)
    updateQueryParams({ scope: newScope, page: 1 })
  }

  const handleClearFilters = () => {
    setSearch('')
    setStatus('All')
    setScope('All')
    setPage(1)
    updateQueryParams({ q: undefined, status: undefined, scope: undefined, page: 1 })
  }

  const handleSort = (field: SortField) => {
    let nextDir: SortDirection = 'asc'
    if (sortField === field) {
      nextDir = sortDirection === 'asc' ? 'desc' : 'asc'
    } else {
      nextDir = field === 'lastScanDate' || field === 'findings' ? 'desc' : 'asc'
    }
    setSortField(field)
    setSortDirection(nextDir)
    updateQueryParams({ sort: field, dir: nextDir })
  }

  const handlePageChange = (newPage: number) => {
    setPage(newPage)
    updateQueryParams({ page: newPage })
  }

  const handlePageSizeChange = (newPageSize: number) => {
    setPageSize(newPageSize)
    setPage(1)
    updateQueryParams({ pageSize: newPageSize, page: 1 })
  }

  const applyTransition = async (id: string, newStatus: string) => {
    setTransitionBusy(true)
    setTransitionErr(null)
    try {
      await api.transitionEngagement(id, newStatus)
      setRefreshKey((k) => k + 1)
      setPendingTransition(null)
      notify(`Engagement is now ${newStatus}.`, 'success')
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Status transition failed'
      setTransitionErr(message)
      notify(message, 'error')
    } finally {
      setTransitionBusy(false)
    }
  }

  // A terminal status cannot be left again, so the row action asks first.
  const handleTransitionStatus = async (id: string, newStatus: string) => {
    if (isTerminalStatus(newStatus)) {
      setTransitionErr(null)
      const target = data?.find((engagement: Engagement) => engagement.id === id)
      setPendingTransition({ id, status: newStatus, name: target?.name ?? id })
      return
    }
    await applyTransition(id, newStatus)
  }

  const handleImportFile = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    setImporting(true)
    setImportErr(null)
    try {
      const engagement = await api.importBundle(await file.text())
      navigate(`/engagements/${engagement.id}`)
    } catch (nextError) {
      setImportErr(nextError instanceof Error ? nextError.message : 'Import failed')
    } finally {
      setImporting(false)
    }
  }

  // Below every hook: an early return above them changed the hook count between
  // renders as soon as ?create=1 was added or removed.
  if (searchParams.get('create') === '1') {
    const assetId = searchParams.get('assetId')
    return (
      <Navigate
        replace
        to={assetId ? `/engagements/new?${new URLSearchParams({ assetId }).toString()}` : '/engagements/new'}
      />
    )
  }

  return (
    <div className="mx-auto max-w-[1600px] animate-fade-in space-y-6">
      {/* Page Header */}
      <header className="flex flex-wrap items-center justify-between gap-4 pb-1">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-primary sm:text-display-xs">
            Engagements
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <input
            ref={fileRef}
            type="file"
            accept="application/json,.json"
            className="hidden"
            onChange={handleImportFile}
          />
          <button
            type="button"
            disabled={importing}
            onClick={() => fileRef.current?.click()}
            className="inline-flex items-center gap-2 rounded-lg border border-secondary bg-primary px-3.5 py-2 text-sm font-semibold text-secondary shadow-xs transition hover:bg-secondary hover:text-primary focus:outline-none focus:ring-2 focus:ring-brand/30 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Upload01 className="size-4 text-tertiary" />
            {importing ? 'Importing…' : 'Import bundle'}
          </button>

          <Link
            to="/engagements/new"
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-brand-solid px-3.5 py-2 text-sm font-semibold text-white shadow-xs transition hover:bg-brand-solid_hover focus:outline-none focus:ring-2 focus:ring-brand/30"
          >
            <Plus className="size-4" />
            New Engagement
          </Link>
        </div>
      </header>

      {/* Import Error Banner */}
      {importErr && (
        <div className="rounded-xl border border-utility-red-200 bg-utility-red-50 p-4 text-xs font-medium text-utility-red-700 dark:border-utility-red-800 dark:bg-utility-red-950/40 dark:text-utility-red-300">
          {importErr}
        </div>
      )}

      {firstLoadFailed ? (
        <PageError error={`Could not load engagements: ${error}`} onRetry={refetch} />
      ) : (
        <>
          {refreshError !== null && (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-high/30 bg-high/10 px-4 py-3 text-sm text-hightext"
            >
              <span className="min-w-0 flex-1 wrap-anywhere">
                The list below is from the last successful load and may be out of date. Could not refresh
                engagements: {refreshError}
              </span>
              <Button color="secondary" size="sm" onPress={refetch} isDisabled={loading}>
                Retry
              </Button>
            </div>
          )}

          {/* KPI Stat Cards Row */}
          <MetricStrip ariaLabel="Engagement summary" className="max-sm:grid-cols-2 max-sm:gap-3 max-sm:pb-3">
            <EngagementStatCard label="Total" value={data ? totalCount : '—'} icon={Target01} tone="info" />
            <EngagementStatCard label="Active" value={data ? activeCount : '—'} icon={Activity} tone="accent" />
            <EngagementStatCard label="Completed" value={data ? completedCount : '—'} icon={CheckCircle} tone="brand" />
            <EngagementStatCard
              label="Unassigned"
              value={data ? unassignedCount : '—'}
              icon={LayersThree01}
              tone={unassignedCount > 0 ? 'warning' : 'default'}
            />
          </MetricStrip>

          {/* Filter Bar */}
          <EngagementFilterBar
            search={search}
            onSearchChange={handleSearchChange}
            status={status}
            onStatusChange={handleStatusChange}
            scope={scope}
            onScopeChange={handleScopeChange}
            onClear={handleClearFilters}
            totalResults={data ? filteredList.length : undefined}
          />

          {/* DataTable */}
          <EngagementTable
            engagements={paginatedList}
            assetNames={assetNames}
            loading={loading && !data}
            isFiltered={Boolean(search.trim() || status !== 'All' || scope !== 'All')}
            sortField={sortField}
            sortDirection={sortDirection}
            onSort={handleSort}
            page={page}
            pageSize={pageSize}
            totalItems={filteredList.length}
            onPageChange={handlePageChange}
            onPageSizeChange={handlePageSizeChange}
            onStatusChange={handleTransitionStatus}
          />
        </>
      )}

      <ConfirmDialog
        open={pendingTransition !== null}
        title="Archive this engagement?"
        description={
          <>
            <strong className="font-semibold text-primary">{pendingTransition?.name}</strong> moves to{' '}
            <span className="font-mono">archived</span>, which is a terminal state: there is no transition back, and
            scans and edits stay closed from then on.
          </>
        }
        confirmLabel="Archive"
        busy={transitionBusy}
        error={transitionErr}
        onConfirm={() => pendingTransition && applyTransition(pendingTransition.id, pendingTransition.status)}
        onCancel={() => {
          setPendingTransition(null)
          setTransitionErr(null)
        }}
      />
    </div>
  )
}
