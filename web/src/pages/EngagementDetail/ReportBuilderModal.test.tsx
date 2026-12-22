import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { downloadReportDoc } from '../../lib/api'
import { ReportBuilderModal } from './ReportBuilderModal'

vi.mock('../../lib/api', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../lib/api')>(),
  downloadReportDoc: vi.fn(),
}))

describe('ReportBuilderModal control mapping', () => {
  beforeEach(() => { vi.clearAllMocks() })

  it.each([
    ['HTML', 'SCA / dependency', 'sca'],
    ['HTML', 'External assessment', 'external'],
    ['DOCX', 'Internal assessment', 'internal'],
  ])('includes the control mapping in the default %s %s request', async (format, profile, type) => {
    render(<ReportBuilderModal engagementId="fixture" onClose={vi.fn()} />)
    fireEvent.click(screen.getByRole('radio', { name: format.toLowerCase() }))
    fireEvent.click(screen.getByRole('radio', { name: profile }))
    expect(screen.getByRole('checkbox', { name: 'Compliance control mapping' })).toBeChecked()
    fireEvent.click(screen.getByRole('button', { name: `Download ${format}` }))
    await waitFor(() => expect(downloadReportDoc).toHaveBeenCalledWith('fixture', format.toLowerCase(), expect.objectContaining({
      type, sections: expect.arrayContaining(['compliance']),
    })))
  })

  it('omits the mapping for the Retest default and allows a reader to request it', async () => {
    render(<ReportBuilderModal engagementId="fixture" onClose={vi.fn()} />)
    fireEvent.click(screen.getByRole('radio', { name: 'html' }))
    fireEvent.click(screen.getByRole('radio', { name: 'Retest' }))
    const controlMapping = screen.getByRole('checkbox', { name: 'Compliance control mapping' })
    expect(controlMapping).not.toBeChecked()
    fireEvent.click(controlMapping)
    fireEvent.click(screen.getByRole('button', { name: 'Download HTML' }))
    await waitFor(() => expect(downloadReportDoc).toHaveBeenCalledWith('fixture', 'html', expect.objectContaining({
      type: 'retest', sections: expect.arrayContaining(['compliance']),
    })))
  })
})
