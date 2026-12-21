import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { mapFinding } from '../../../lib/api/findings'
import { FindingSourcePosition } from './FindingDetail'

describe('FindingSourcePosition', () => {
  it('uses the saved authored source when two findings share a line number', () => {
    const patch = mapFinding({
      ID: 'patch', Kind: 'misconfig', Title: 'Recorded patch',
      SourceLocation: { file: 'overlay/job-patch.yaml', start_line: 11, origin: 'field' },
    })
    const base = mapFinding({
      ID: 'base', Kind: 'misconfig', Title: 'Unchanged field',
      SourceLocation: { file: 'base/job.yaml', start_line: 11, origin: 'field' },
    })
    const { rerender } = render(<FindingSourcePosition finding={patch} />)
    expect(screen.getByText('overlay/job-patch.yaml:11')).toBeInTheDocument()
    expect(screen.queryByText('base/job.yaml:11')).not.toBeInTheDocument()

    rerender(<FindingSourcePosition finding={base} />)
    expect(screen.getByText('base/job.yaml:11')).toBeInTheDocument()
    expect(screen.queryByText('overlay/job-patch.yaml:11')).not.toBeInTheDocument()
  })

  it('qualifies a fallback and leaves an older result without a source range blank', () => {
    const fallback = mapFinding({
      ID: 'fallback', Kind: 'misconfig',
      SourceLocation: { file: 'base/job.yaml', start_line: 2, origin: 'resource' },
    })
    const { container, rerender } = render(<FindingSourcePosition finding={fallback} />)
    expect(screen.getByText('Resource declaration:')).toBeInTheDocument()
    expect(screen.queryByText('Authored field:')).not.toBeInTheDocument()
    expect(screen.getByText('base/job.yaml:2')).toBeInTheDocument()

    rerender(<FindingSourcePosition finding={mapFinding({ ID: 'legacy', Kind: 'misconfig' })} />)
    expect(container).toBeEmptyDOMElement()
  })
})
