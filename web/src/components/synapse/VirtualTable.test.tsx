import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { VirtualTable, type Column } from './VirtualTable'

type Row = { id: string; name: string }

const columns: Column<Row>[] = [
  { header: 'Name', className: 'flex-1', cell: (r) => r.name },
]

const rows: Row[] = [
  { id: '1', name: 'web01' },
  { id: '2', name: 'db01' },
]

describe('VirtualTable footer', () => {
  it('uses the singular label for one row', () => {
    render(<VirtualTable items={rows.slice(0, 1)} columns={columns} rowKey={(r) => r.id} />)
    expect(screen.getByText('1 row')).toBeInTheDocument()
  })

  it('uses the plural label for two rows', () => {
    render(<VirtualTable items={rows} columns={columns} rowKey={(r) => r.id} />)
    expect(screen.getByText('2 rows')).toBeInTheDocument()
  })

  it('uses the singular label in the filtered-total footer', () => {
    render(<VirtualTable items={rows.slice(0, 1)} columns={columns} rowKey={(r) => r.id} totalItems={3} />)
    expect(screen.getByText('1 row shown · 3 total after current filters')).toBeInTheDocument()
  })

  it('uses the plural label in the filtered-total footer', () => {
    render(<VirtualTable items={rows} columns={columns} rowKey={(r) => r.id} totalItems={3} />)
    expect(screen.getByText('2 rows shown · 3 total after current filters')).toBeInTheDocument()
  })
})
