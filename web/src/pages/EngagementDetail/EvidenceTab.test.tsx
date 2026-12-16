import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { EvidenceLedger } from '../../lib/types'
import { EvidenceIntegrity } from './EvidenceTab'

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
