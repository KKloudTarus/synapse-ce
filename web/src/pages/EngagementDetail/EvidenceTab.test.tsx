import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import { CaptureEvidenceForm } from './EvidenceTab'

vi.mock('../../lib/api', () => ({
  api: { captureEvidence: vi.fn() },
}))

const keyOfCall = (n: number) => vi.mocked(api.captureEvidence).mock.calls[n][5]

function chooseFile(container: HTMLElement, file: File) {
  const input = container.querySelector('input[type="file"]') as HTMLInputElement
  fireEvent.change(input, { target: { files: [file] } })
}

async function capture() {
  await userEvent.click(screen.getByRole('button', { name: /Capture/ }))
}

describe('CaptureEvidenceForm idempotency', () => {
  beforeEach(() => vi.resetAllMocks())

  it('reuses the key when an unchanged capture is retried after a failure', async () => {
    vi.mocked(api.captureEvidence).mockRejectedValueOnce(new Error('Cannot reach the API')).mockResolvedValueOnce({} as never)
    const onCaptured = vi.fn()
    const { container } = render(<CaptureEvidenceForm engagementId="eng-1" onCaptured={onCaptured} />)
    chooseFile(container, new File(['bytes'], 'shot.png', { type: 'image/png' }))

    await capture()
    expect(await screen.findByText('Cannot reach the API')).toBeInTheDocument()
    await capture()

    await waitFor(() => expect(onCaptured).toHaveBeenCalledTimes(1))
    expect(api.captureEvidence).toHaveBeenCalledTimes(2)
    expect(keyOfCall(0)).toBeTruthy()
    expect(keyOfCall(1)).toBe(keyOfCall(0))
  })

  it('starts a new key when the note changes before the retry', async () => {
    vi.mocked(api.captureEvidence).mockRejectedValueOnce(new Error('Capture failed')).mockResolvedValueOnce({} as never)
    const { container } = render(<CaptureEvidenceForm engagementId="eng-1" onCaptured={vi.fn()} />)
    chooseFile(container, new File(['bytes'], 'shot.png'))

    await capture()
    await screen.findByText('Capture failed')
    await userEvent.type(screen.getByLabelText('Evidence note'), 'login page')
    await capture()

    await waitFor(() => expect(api.captureEvidence).toHaveBeenCalledTimes(2))
    expect(keyOfCall(1)).not.toBe(keyOfCall(0))
  })

  it('starts a new key when a different file is chosen', async () => {
    vi.mocked(api.captureEvidence).mockRejectedValueOnce(new Error('Capture failed')).mockResolvedValueOnce({} as never)
    const { container } = render(<CaptureEvidenceForm engagementId="eng-1" onCaptured={vi.fn()} />)
    chooseFile(container, new File(['bytes'], 'shot.png'))

    await capture()
    await screen.findByText('Capture failed')
    chooseFile(container, new File(['other bytes'], 'shot.png'))
    await capture()

    await waitFor(() => expect(api.captureEvidence).toHaveBeenCalledTimes(2))
    expect(keyOfCall(1)).not.toBe(keyOfCall(0))
  })

  it('uses a fresh key for the next capture after a success', async () => {
    vi.mocked(api.captureEvidence).mockResolvedValue({} as never)
    const { container } = render(<CaptureEvidenceForm engagementId="eng-1" onCaptured={vi.fn()} />)
    const file = new File(['bytes'], 'shot.png')
    chooseFile(container, file)
    await capture()
    await waitFor(() => expect(api.captureEvidence).toHaveBeenCalledTimes(1))

    chooseFile(container, file)
    await capture()

    await waitFor(() => expect(api.captureEvidence).toHaveBeenCalledTimes(2))
    expect(keyOfCall(1)).not.toBe(keyOfCall(0))
  })

  it('starts a new key when the engagement changes', async () => {
    vi.mocked(api.captureEvidence).mockRejectedValueOnce(new Error('Capture failed')).mockResolvedValueOnce({} as never)
    const file = new File(['bytes'], 'shot.png')
    const { container, rerender } = render(<CaptureEvidenceForm engagementId="eng-1" onCaptured={vi.fn()} />)
    chooseFile(container, file)
    await capture()
    await screen.findByText('Capture failed')

    rerender(<CaptureEvidenceForm engagementId="eng-2" onCaptured={vi.fn()} />)
    await capture()

    await waitFor(() => expect(api.captureEvidence).toHaveBeenCalledTimes(2))
    expect(vi.mocked(api.captureEvidence).mock.calls[1][0]).toBe('eng-2')
    expect(keyOfCall(1)).not.toBe(keyOfCall(0))
  })
})
