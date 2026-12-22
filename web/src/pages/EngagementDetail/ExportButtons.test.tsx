import { FileIcon } from '@untitledui/file-icons'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ExportButtons } from './ExportButtons'

afterEach(() => vi.unstubAllGlobals())

describe('Engagement SBOM downloads', () => {
  it.each([
    ['SPDX 3.0.1', '/api/v1/engagements/fixture/export/spdx'],
    ['SPDX 2.3', '/api/v1/engagements/fixture/export/spdx?version=2.3'],
    ['CycloneDX 1.6', '/api/v1/engagements/fixture/export/cyclonedx'],
  ])('shows a JSON icon and requests the selected %s format', async (label, path) => {
    const fetch = vi.fn().mockResolvedValue(new Response(null, { status: 204 }))
    vi.stubGlobal('fetch', fetch)
    const user = userEvent.setup()
    render(<ExportButtons engagementId="fixture" scan={null} onChanged={vi.fn()} publishing={false} onTogglePublishing={vi.fn()} />)

    await user.click(screen.getByRole('button', { name: 'Export' }))
    const item = await screen.findByRole('menuitem', { name: label })
    const jsonIcon = render(<FileIcon type="json" />).container.querySelector('svg')!
    expect(item.querySelector('svg')!.innerHTML).toBe(jsonIcon.innerHTML)
    await user.click(item)

    await waitFor(() => expect(fetch).toHaveBeenCalledExactlyOnceWith(path, expect.any(Object)))
  })
})
