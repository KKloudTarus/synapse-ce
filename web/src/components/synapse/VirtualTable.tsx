import { useVirtualizer } from '@tanstack/react-virtual'
import { useRef, type KeyboardEvent, type ReactNode } from 'react'
import { cn } from '../ui'

export interface Column<T> {
  header: ReactNode
  /** Width/grow/alignment classes, applied to both the header and the cells. */
  className?: string
  cell: (item: T) => ReactNode
}

/** A windowed table that renders only the visible rows – for SBOMs / vuln lists
 *  that can run to thousands of rows (docs/04-ui-ux.md: virtualize > 50 rows). */
export function VirtualTable<T>({
  ariaLabel,
  columns,
  items,
  rowKey,
  rowHeight = 46,
  maxHeightClass = 'max-h-[60vh]',
  tableMinWidthClass = 'min-w-full',
  headerClassName,
  rowClassName,
  totalItems,
  onRowClick,
  rowAriaLabel,
}: {
  ariaLabel?: string
  columns: Column<T>[]
  items: T[]
  rowKey: (item: T, index: number) => string
  rowHeight?: number | ((item: T) => number)
  maxHeightClass?: string
  tableMinWidthClass?: string
  headerClassName?: string
  rowClassName?: string | ((item: T) => string)
  totalItems?: number
  /** When set, each row is clickable (and keyboard-activatable) and invokes this with the row item. */
  onRowClick?: (item: T) => void
  /** Accessible label for a clickable row (screen-reader cue that it activates). Used only with onRowClick. */
  rowAriaLabel?: (item: T) => string
}) {
  const parentRef = useRef<HTMLDivElement>(null)
  const v = useVirtualizer({
    count: items.length,
    getScrollElement: () => parentRef.current,
    estimateSize: (index) => (typeof rowHeight === 'function' ? rowHeight(items[index]) : rowHeight),
    overscan: 12,
  })

  // Before the parent element is measured the virtualizer returns nothing, so
  // fall back to the caller's own size estimate rather than a hardcoded height.
  const estimateSize = (index: number) => (typeof rowHeight === 'function' ? rowHeight(items[index]) : rowHeight)
  const virtualItems = v.getVirtualItems()
  let fallbackStart = 0
  const renderedItems =
    virtualItems.length > 0
      ? virtualItems
      : items.slice(0, Math.min(items.length, 60)).map((_, index) => {
          const size = estimateSize(index)
          const start = fallbackStart
          fallbackStart += size
          return { index, start, size }
        })
  const totalSize =
    v.getTotalSize() || items.reduce((sum, _item, index) => sum + estimateSize(index), 0)
  const rowsLabel = `${items.length.toLocaleString()} ${items.length === 1 ? 'row' : 'rows'}`

  return (
    <div
      ref={parentRef}
      role="table"
      aria-label={ariaLabel}
      tabIndex={ariaLabel ? 0 : undefined}
      data-testid="virtual-table"
      aria-rowcount={items.length + 1}
      className={cn('overflow-auto focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-brand', maxHeightClass)}
    >
      <div className={tableMinWidthClass}>
        <div role="rowgroup">
          <div
            role="row"
            aria-rowindex={1}
            className={cn(
              'sticky top-0 z-20 flex items-center gap-3 border-y border-borderstrong bg-elevated/95 px-4 py-3 text-[11px] uppercase tracking-[0.14em] text-foreground shadow-sm backdrop-blur',
              headerClassName,
            )}
          >
            {columns.map((c, i) => (
              <div key={i} role="columnheader" className={cn('font-semibold', c.className)}>
                {c.header}
              </div>
            ))}
          </div>
        </div>
        <div role="rowgroup" style={{ height: `${totalSize}px`, position: 'relative' }}>
          {renderedItems.map((vi) => {
            const item = items[vi.index]
            return (
              <div
                key={rowKey(item, vi.index)}
                role="row"
                aria-rowindex={vi.index + 2}
                {...(onRowClick
                  ? {
                      tabIndex: 0,
                      'aria-label': rowAriaLabel?.(item),
                      onClick: () => onRowClick(item),
                      onKeyDown: (e: KeyboardEvent) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          onRowClick(item)
                        }
                      },
                    }
                  : {})}
                className={cn(
                  'absolute left-0 top-0 flex w-full items-center gap-3 border-b border-border/60 px-4 text-sm hover:bg-elevated/40',
                  onRowClick &&
                    'cursor-pointer focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-brand',
                  typeof rowClassName === 'function' ? rowClassName(item) : rowClassName,
                )}
                style={{ height: `${vi.size}px`, transform: `translateY(${vi.start}px)` }}
              >
                {columns.map((c, i) => (
                  <div key={i} role="cell" className={cn('min-w-0 truncate', c.className)}>
                    {c.cell(item)}
                  </div>
                ))}
              </div>
            )
          })}
        </div>
        <div className="border-t border-border px-4 py-2 text-xs text-mutedfg tabular-nums">
          {totalItems === undefined
            ? rowsLabel
            : `${rowsLabel} shown · ${totalItems.toLocaleString()} total after current filters`}
        </div>
      </div>
    </div>
  )
}
