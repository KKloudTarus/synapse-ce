import { File02 } from '@untitledui/icons'
import { Link } from 'react-router-dom'
import { useFindingSourceLink, type LocatedFinding } from '../../hooks/useFindingSourceLink'

/** The location of a finding. It links to the scanned source when that can be opened, and is text otherwise. */
export function FindingLocation({ projectKey, finding, branch }: { projectKey: string; finding: LocatedFinding; branch: string | null }) {
  const to = useFindingSourceLink(projectKey, finding, branch)
  return (
    <>
      <File02 className="size-3.5 text-tertiary shrink-0" aria-hidden="true" />
      {to ? (
        <Link
          to={to}
          title="Open the scanned source at this line"
          className="truncate rounded text-brand-secondary underline underline-offset-2 hover:text-brand-secondary_hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-brand/60"
        >
          {finding.location}
        </Link>
      ) : (
        <span className="truncate">{finding.location}</span>
      )}
    </>
  )
}
