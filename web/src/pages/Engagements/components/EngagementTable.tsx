import { useState, type FC } from 'react'
import { copyText } from '../../../lib/clipboard'
import { Link, useNavigate } from 'react-router-dom'
import {
  ChevronUp,
  ChevronDown,
  ArrowLeft,
  ArrowRight,
  Copy01,
  Check,
  Target01,
} from '@untitledui/icons'
import { Tooltip, TooltipTrigger } from '../../../components/base/tooltip/tooltip'
import { StatusPill } from './StatusPill'
import { EngagementRowActions } from './EngagementRowActions'
import { SeverityBuckets } from '../../../components/synapse/SeverityCount'
import { ScanStatusPill, scanStateOf, type ScanState } from '../../../components/synapse/ScanStatusPill'
import { scanExecutionOf } from '../../../lib/scanExecution'
import type { Engagement } from '../../../lib/types'
import type { SortField, SortDirection } from '../types'

/** A running job reads as waiting, executing or pending from its recorded stage; never execution by default. */
function lastScanStateOf(engagement: Pick<Engagement, 'lastScanStatus' | 'lastScanStage' | 'lastScanQueueState'>): ScanState {
  switch (scanExecutionOf(engagement.lastScanStatus, engagement.lastScanStage, engagement.lastScanQueueState)) {
    case 'queued':
      return 'queued'
    case 'retry':
      return 'retry'
    case 'executing':
      return 'running'
    case 'unknown':
      return 'pending'
    default:
      return scanStateOf(engagement.lastScanStatus ?? 'succeeded')
  }
}

const columns = [
  { field: 'name', label: 'Name', className: 'rounded-tl-xl' },
  { field: 'repository', label: 'In Scope', className: 'w-1/5' },
  { field: 'status', label: 'Status', className: 'w-32' },
  { field: 'findings', label: 'Findings', className: 'w-[22%]' },
  { field: 'lastScanDate', label: 'Last Scan', className: 'w-40' },
] as const

export interface EngagementTableProps {
  engagements: Engagement[]
  assetNames: Record<string, string>
  loading?: boolean
  isFiltered?: boolean
  sortField: SortField
  sortDirection: SortDirection
  onSort: (field: SortField) => void
  page: number
  pageSize: number
  totalItems: number
  onPageChange: (newPage: number) => void
  onPageSizeChange: (newPageSize: number) => void
  onStatusChange?: (id: string, newStatus: string) => Promise<void>
  onDelete?: (id: string) => Promise<void>
}

function formatRelativeTime(dateString: string | null | undefined): string {
  if (!dateString) return 'N/A'
  const date = new Date(dateString)
  if (isNaN(date.getTime())) return 'N/A'
  const now = Date.now()
  const diffSec = Math.floor((now - date.getTime()) / 1000)
  if (diffSec < 60) return 'Just now'
  const diffMin = Math.floor(diffSec / 60)
  if (diffMin < 60) return `${diffMin}m ago`
  const diffHours = Math.floor(diffMin / 60)
  if (diffHours < 24) return `${diffHours}h ago`
  const diffDays = Math.floor(diffHours / 24)
  if (diffDays < 30) return `${diffDays}d ago`
  return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' })
}

export const EngagementTable: FC<EngagementTableProps> = ({
  engagements,
  assetNames,
  loading = false,
  isFiltered = false,
  sortField,
  sortDirection,
  onSort,
  page,
  pageSize,
  totalItems,
  onPageChange,
  onPageSizeChange,
  onStatusChange,
  onDelete,
}) => {
  const navigate = useNavigate()
  const [copiedId, setCopiedId] = useState<string | null>(null)

  const copyToClipboard = (id: string, e: React.MouseEvent) => {
    e.stopPropagation()
    copyText(id)
    setCopiedId(id)
    setTimeout(() => setCopiedId(null), 2000)
  }

  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize))
  const startIndex = (page - 1) * pageSize + 1
  const endIndex = Math.min(totalItems, page * pageSize)

  const SortIcon = sortDirection === 'asc' ? ChevronUp : ChevronDown

  return (
    <div className="rounded-xl border border-secondary bg-primary shadow-xs">
      <div className="@container">
        <div className="flex items-center gap-2 rounded-t-xl border-b border-secondary bg-secondary px-4 py-2 @5xl:hidden">
          <label className="flex min-w-0 flex-1 items-center gap-2 text-xs font-medium text-secondary">
            Sort
            <select
              aria-label="Sort engagements by"
              value={sortField}
              onChange={(event) => onSort(event.target.value as SortField)}
              className="h-10 min-w-0 flex-1 rounded-lg border border-secondary bg-primary px-2 text-sm text-primary focus-visible:ring-2 focus-visible:ring-brand"
            >
              {columns.map(({ field, label }) => <option key={field} value={field}>{label}</option>)}
            </select>
          </label>
          <button
            type="button"
            aria-label={sortDirection === 'asc' ? 'Sort descending' : 'Sort ascending'}
            onClick={() => onSort(sortField)}
            className="inline-flex size-10 items-center justify-center rounded-lg border border-secondary bg-primary text-secondary hover:text-primary focus-visible:ring-2 focus-visible:ring-brand"
          >
            <SortIcon className="size-4" aria-hidden="true" />
          </button>
        </div>
        <table className="block w-full table-fixed border-collapse text-left text-sm @5xl:table" role="table" aria-rowcount={totalItems + 1}>
          <thead className="hidden @5xl:table-header-group">
            <tr className="border-b border-secondary bg-secondary text-xs font-semibold text-tertiary">
              {columns.map(({ field, label, className }) => (
                <th key={field} scope="col" className={className}
                  aria-sort={sortField !== field ? undefined : sortDirection === 'asc' ? 'ascending' : 'descending'}>
                  <button
                    type="button"
                    onClick={() => onSort(field)}
                    className="flex min-h-11 w-full items-center gap-1.5 px-4 font-semibold text-secondary hover:text-primary focus-visible:ring-2 focus-visible:ring-brand"
                  >
                    {label}
                    {sortField === field && <SortIcon className="size-3.5 text-primary" aria-hidden="true" />}
                  </button>
                </th>
              ))}
              <th scope="col" className="w-16 rounded-tr-xl">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody className="block divide-y divide-secondary @5xl:table-row-group">
            {loading ? (
              // Loading skeleton rows
              Array.from({ length: 6 }).map((_, idx) => (
                <tr key={`skeleton-${idx}`} className="block animate-pulse @5xl:table-row @max-5xl:[&>td:not(:first-child)]:hidden">
                  <td className="px-5 py-4">
                    <div className="h-4 w-36 rounded bg-secondary" />
                    <div className="mt-1.5 h-3 w-24 rounded bg-secondary/60" />
                  </td>
                  <td className="px-4 py-4">
                    <div className="h-4 w-28 rounded bg-secondary" />
                  </td>
                  <td className="px-4 py-4">
                    <div className="h-5 w-16 rounded-full bg-secondary" />
                  </td>
                  <td className="px-4 py-4">
                    <div className="h-4 w-20 rounded bg-secondary" />
                  </td>
                  <td className="px-4 py-4">
                    <div className="h-4 w-20 rounded bg-secondary" />
                  </td>
                  <td className="px-4 py-4 text-right">
                    <div className="ml-auto size-6 rounded bg-secondary" />
                  </td>
                </tr>
              ))
            ) : engagements.length === 0 ? (
              <tr className="block @5xl:table-row">
                <td colSpan={6} className="block px-5 py-10 text-center @5xl:table-cell">
                  <div className="mx-auto flex max-w-sm flex-col items-center">
                    <div className="flex size-10 items-center justify-center rounded-full bg-secondary text-quaternary">
                      <Target01 className="size-5" />
                    </div>
                    <h3 className="mt-3 text-sm font-semibold text-primary">
                      {isFiltered ? 'No engagements found' : 'No engagements yet'}
                    </h3>
                    <p className="mt-1 text-xs text-tertiary">
                      {isFiltered
                        ? 'Try adjusting your search query or filter parameters.'
                        : 'Create one to define an authorized testing scope and connect the assessment to an Asset.'}
                    </p>
                  </div>
                </td>
              </tr>
            ) : (
              engagements.map((engagement) => {
                const targetRepo =
                  engagement.inScope.find((s) => s.kind === 'repo')?.value ||
                  engagement.inScope[0]?.value ||
                  (engagement.businessAssetId ? assetNames[engagement.businessAssetId] : 'N/A')

                const findingsCount = engagement.findingsCount ?? null
                const totalFindings = findingsCount?.total ?? 0

                return (
                  <tr
                    key={engagement.id}
                    onClick={() => navigate(`/engagements/${engagement.id}`)}
                    className="group grid cursor-pointer grid-cols-[minmax(0,1fr)_auto] items-start gap-x-3 gap-y-2 p-4 transition-colors hover:bg-secondary @5xl:table-row"
                  >
                    {/* Column 1: Name + ID */}
                    <td className="min-w-0 @5xl:px-4 @5xl:py-3.5">
                      <div className="min-w-0">
                        <Link
                          to={`/engagements/${engagement.id}`}
                          onClick={(e) => e.stopPropagation()}
                          className="font-semibold text-primary wrap-anywhere transition-colors group-hover:text-brand-secondary focus-visible:ring-2 focus-visible:ring-brand"
                        >
                          {engagement.name || 'Untitled'}
                        </Link>
                        <div className="mt-0.5 flex flex-wrap items-center gap-x-1 font-mono text-xs text-tertiary">
                          <span className="truncate" title={engagement.id}>
                            {engagement.id.slice(0, 16)}
                            {engagement.id.length > 16 ? '…' : ''}
                          </span>
                          <button
                            type="button"
                            onClick={(e) => copyToClipboard(engagement.id, e)}
                            title="Copy ID"
                            aria-label={`Copy ID ${engagement.id}`}
                            className="inline-flex size-8 items-center justify-center rounded text-tertiary hover:text-primary focus-visible:ring-2 focus-visible:ring-brand"
                          >
                            {copiedId === engagement.id ? (
                              <Check className="size-3 text-utility-green-600 dark:text-utility-green-400" />
                            ) : (
                              <Copy01 className="size-3" />
                            )}
                          </button>
                          {engagement.client && (
                            <span className="wrap-anywhere">{engagement.client}</span>
                          )}
                        </div>
                      </div>
                    </td>

                    {/* Column 2: Repository / Scope */}
                    <td className="min-w-0 @5xl:px-4 @5xl:py-3.5">
                      <span className="sr-only @5xl:hidden">In scope</span>
                      <div className="font-mono text-xs text-secondary wrap-anywhere @5xl:truncate" title={targetRepo}>
                        {targetRepo}
                      </div>
                      {engagement.businessAssetId && assetNames[engagement.businessAssetId] && (
                        <div className="text-[11px] text-tertiary wrap-anywhere @5xl:truncate">
                          Asset: {assetNames[engagement.businessAssetId]}
                        </div>
                      )}
                    </td>

                    {/* Column 3: Status */}
                    <td className="col-start-2 row-start-2 justify-self-end @5xl:px-4 @5xl:py-3.5">
                      <StatusPill status={engagement.status} />
                    </td>

                    {/* Column 4: Findings breakdown */}
                    <td className="col-span-full flex items-baseline gap-2 @5xl:table-cell @5xl:px-4 @5xl:py-3.5">
                      <span className="text-xs font-medium text-tertiary @5xl:hidden">Findings</span>
                      {findingsCount === null ? (
                        // The list endpoint does not carry counts. Rendering 0
                        // here read as "no findings" on engagements with
                        // hundreds, so say "unknown" instead of guessing.
                        <Tooltip
                          title="Not reported"
                          description="not reported by the list endpoint"
                          placement="top"
                          arrow
                        >
                          <TooltipTrigger aria-label="Findings count not reported by the list endpoint">
                            <span className="font-mono text-xs text-tertiary cursor-help">&mdash;</span>
                          </TooltipTrigger>
                        </Tooltip>
                      ) : totalFindings > 0 ? (
                        <SeverityBuckets
                          total={totalFindings}
                          counts={{ critical: findingsCount?.critical ?? 0, high: findingsCount?.high ?? 0, medium: findingsCount?.medium ?? 0, low: findingsCount?.low ?? 0 }}
                        />
                      ) : engagement.lastScanStatus === 'running' ? (
                        <span className="font-mono text-xs text-quaternary" title="No findings from previous runs; the current scan has not finished">&mdash;</span>
                      ) : engagement.lastScanDate ? (
                        <span className="font-mono text-xs text-tertiary">0</span>
                      ) : (
                        <span className="font-mono text-xs text-quaternary">Not scanned</span>
                      )}
                    </td>

                    {/* Column 5: Last Scan carries the scan's state and time, never the creation time. */}
                    <td className="col-span-full flex items-center gap-2 @5xl:table-cell @5xl:px-4 @5xl:py-3.5">
                      <span className="shrink-0 text-xs font-medium text-tertiary @5xl:hidden">Last scan</span>
                      {engagement.lastScanDate ? (
                        <div className="flex flex-wrap items-center gap-1.5" title={engagement.lastScanDate}>
                          <ScanStatusPill state={lastScanStateOf(engagement)} />
                          <span className="font-mono text-xs text-tertiary">
                            {engagement.lastScanStatus === 'running' ? `submitted ${formatRelativeTime(engagement.lastScanDate).replace(/^Just now$/, 'just now')}` : formatRelativeTime(engagement.lastScanDate)}
                          </span>
                        </div>
                      ) : (
                        <span
                          className="font-mono text-xs text-quaternary"
                          title={engagement.createdAt ? `Created ${formatRelativeTime(engagement.createdAt)}, no scan has run` : 'No scan has run'}
                        >
                          Not scanned
                        </span>
                      )}
                    </td>

                    {/* Column 6: Actions menu */}
                    <td className="col-start-2 row-start-1 text-right @5xl:px-4 @5xl:py-3.5" onClick={(e) => e.stopPropagation()}>
                      <EngagementRowActions
                        engagement={engagement}
                        onStatusChange={onStatusChange}
                        onDelete={onDelete}
                      />
                    </td>
                  </tr>
                )
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      <footer className="flex flex-wrap items-center justify-between gap-3 border-t border-secondary px-4 py-3.5">
        <div className="flex flex-wrap items-center gap-3 text-xs text-tertiary">
          <span>
            Showing <strong className="font-semibold text-secondary">{totalItems === 0 ? 0 : startIndex}</strong>–
            <strong className="font-semibold text-secondary">{endIndex}</strong> of{' '}
            <strong className="font-semibold text-secondary">{totalItems}</strong> engagements
          </span>

          <div className="flex items-center gap-1.5">
            <label htmlFor="page-size-select" className="text-xs text-tertiary">
              Rows:
            </label>
            <select
              id="page-size-select"
              value={pageSize}
              onChange={(e) => onPageSizeChange(Number(e.target.value))}
              aria-label="Rows per page"
              className="h-9 rounded border border-secondary bg-primary px-2 text-xs font-medium text-secondary shadow-xs outline-none focus:border-brand"
            >
              <option value={10}>10</option>
              <option value={20}>20</option>
              <option value={50}>50</option>
            </select>
          </div>
        </div>

        {/* Page navigation */}
        <div className="flex items-center gap-1">
          <button
            type="button"
            disabled={page <= 1}
            onClick={() => onPageChange(page - 1)}
            aria-label="Previous page"
            className="inline-flex items-center gap-1 rounded-lg border border-secondary bg-primary px-2.5 py-1.5 text-xs font-semibold text-secondary shadow-xs transition hover:bg-secondary hover:text-primary disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ArrowLeft className="size-3.5" />
          </button>

          <div className="px-2 text-xs font-medium text-secondary">
            Page {page} of {totalPages}
          </div>

          <button
            type="button"
            disabled={page >= totalPages}
            onClick={() => onPageChange(page + 1)}
            aria-label="Next page"
            className="inline-flex items-center gap-1 rounded-lg border border-secondary bg-primary px-2.5 py-1.5 text-xs font-semibold text-secondary shadow-xs transition hover:bg-secondary hover:text-primary disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ArrowRight className="size-3.5" />
          </button>
        </div>
      </footer>
    </div>
  )
}
