import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import type { EvidenceLedger } from '../../lib/types'
import { CaptureEvidenceForm, EvidenceIntegrity } from './EvidenceTab'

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

  it('starts a new key when the file is removed and chosen again', async () => {
    vi.mocked(api.captureEvidence).mockRejectedValueOnce(new Error('Capture failed')).mockResolvedValueOnce({} as never)
    const file = new File(['bytes'], 'shot.png')
    const { container } = render(<CaptureEvidenceForm engagementId="eng-1" onCaptured={vi.fn()} />)
    chooseFile(container, file)
    await capture()
    await screen.findByText('Capture failed')

    await userEvent.click(screen.getByRole('button', { name: 'Remove file' }))
    chooseFile(container, file)
    await capture()

    await waitFor(() => expect(api.captureEvidence).toHaveBeenCalledTimes(2))
    expect(keyOfCall(1)).not.toBe(keyOfCall(0))
  })
})

describe('CaptureEvidenceForm while a capture is in flight', () => {
  beforeEach(() => vi.resetAllMocks())

  it('locks the draft until the pending capture settles, so success clears only what was submitted', async () => {
    let resolve: (v: never) => void = () => {}
    vi.mocked(api.captureEvidence).mockImplementationOnce(() => new Promise<never>((r) => (resolve = r)))
    const onCaptured = vi.fn()
    const { container } = render(<CaptureEvidenceForm engagementId="eng-1" onCaptured={onCaptured} />)
    chooseFile(container, new File(['bytes'], 'one.png'))
    await userEvent.type(screen.getByLabelText('Evidence note'), 'first draft')

    await capture()
    await waitFor(() => expect(api.captureEvidence).toHaveBeenCalledTimes(1))

    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement
    const noteInput = screen.getByLabelText('Evidence note') as HTMLInputElement
    expect(fileInput).toBeDisabled()
    expect(noteInput).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Remove file' })).toBeDisabled()

    // A typed edit cannot land while the first request is pending.
    await userEvent.type(noteInput, ' second draft')
    expect(noteInput.value).toBe('first draft')

    resolve({} as never)
    await waitFor(() => expect(onCaptured).toHaveBeenCalledTimes(1))
    expect(noteInput).not.toBeDisabled()
    expect(fileInput).not.toBeDisabled()
    expect(noteInput.value).toBe('')
    expect(screen.getByText('Drop file or click to choose')).toBeInTheDocument()
  })
})

function ledger(over: Partial<EvidenceLedger>): EvidenceLedger {
  return { items: [], intact: true, intactReported: true, head: '', verified: 2, error: '', ...over }
}

describe('EvidenceIntegrity', () => {
  it('shows an intact chain only for an explicit verdict', () => {
    render(<EvidenceIntegrity ledger={ledger({})} />)
    expect(screen.getByText('Evidence chain intact')).toBeInTheDocument()
  })

  it('shows a reported failure as tampered', () => {
    render(<EvidenceIntegrity ledger={ledger({ intact: false, error: 'link 2 hash mismatch' })} />)
    expect(screen.getByText('Evidence chain TAMPERED')).toBeInTheDocument()
    expect(screen.getByText(/link 2 hash mismatch/)).toBeInTheDocument()
  })

  it('shows a missing verdict as not verified, neither intact nor tampered', () => {
    render(<EvidenceIntegrity ledger={ledger({ intact: false, intactReported: false })} />)
    expect(screen.getByText('Evidence chain not verified')).toBeInTheDocument()
    expect(screen.queryByText('Evidence chain intact')).not.toBeInTheDocument()
    expect(screen.queryByText('Evidence chain TAMPERED')).not.toBeInTheDocument()
  })
})
