import { fireEvent, render, screen, within } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import { buildFinding } from '../../../test/projectAnalysisFixtures'
import { FindingsTable } from './FindingsTable'

it('keeps compact sorting in sync with the table and selection independent of expansion', () => {
  const finding = buildFinding('alpha', 'Kiểm tra phiên bản', 'sca', 'high')
  const props = {
    rows: [finding], page: 1, expanded: new Set<string>(), focusedFindingId: '', engagementId: 'demo',
    vulnByKey: new Map(), triageByKey: new Map(), onUpdated: vi.fn(), onReload: vi.fn(),
    onSort: vi.fn(), onToggle: vi.fn(), onToggleTicket: vi.fn(),
  }
  const { rerender } = render(<FindingsTable {...props} />)
  const picker = screen.getByRole('combobox', { name: 'Sort findings by' })
  expect(picker).toHaveDisplayValue('Default order')
  fireEvent.change(picker, { target: { value: 'severity' } })
  expect(props.onSort).toHaveBeenCalledWith('severity')

  rerender(<FindingsTable {...props} sortKey="severity" sortDirection="desc" />)
  expect(picker).toHaveDisplayValue('Severity')
  expect(screen.getByRole('columnheader', { name: 'Severity' })).toHaveAttribute('aria-sort', 'descending')
  fireEvent.click(screen.getByRole('button', { name: 'Sort ascending' }))
  expect(props.onSort).toHaveBeenCalledTimes(2)
  const row = within(screen.getByRole('row', { name: /Kiểm tra phiên bản/ }))
  fireEvent.click(row.getByRole('checkbox'))
  expect(props.onToggleTicket).toHaveBeenCalledWith('alpha')
  expect(props.onToggle).not.toHaveBeenCalled()
  fireEvent.click(row.getByRole('button', { name: /Toggle details/ }))
  expect(props.onToggle).toHaveBeenCalledWith('alpha')
  expect(row.getByRole('combobox', { name: /Triage status/ })).toBeEnabled()
})
