import { useState } from 'react'
import { Badge } from '../../../components/base/badges/badges'
import { Tooltip, TooltipTrigger } from '../../../components/base/tooltip/tooltip'
import { InfoNote, Input } from '../../../components/ui'
import type { NotificationEventVariable } from '../../../lib/api/notifications'
import { ANY_EVENT } from './shared'

const CLASS_INFO: Record<string, string> = {
  signal: 'Signal: safe for every channel.',
  summary: 'Summary: needs a channel cleared for summaries or details.',
  detail: 'Detail: only channels cleared for full detail receive it.',
}

/**
 * Lists the variables the selected event exposes; pressing one inserts it at the cursor of the field
 * last focused. Each entry explains itself in a tooltip: description, data class and list cap.
 */
export function VariablePicker({
  eventType,
  variables,
  target,
  disabled,
  onInsert,
}: {
  eventType: string
  variables: NotificationEventVariable[]
  target: string
  disabled?: boolean
  onInsert: (token: string) => void
}) {
  const [query, setQuery] = useState('')
  const search = query.trim().toLowerCase()
  const matches = variables.filter((variable) => [variable.name, variable.description, variable.class].some((value) => value?.toLowerCase().includes(search)))
  return (
    <section aria-labelledby="template-variables-heading" className="space-y-3">
      <div className="flex items-center gap-1.5">
        <h3 id="template-variables-heading" className="text-sm font-semibold text-primary">
          Variables
        </h3>
        <InfoNote label="About template variables">
          Press a variable to insert it at the cursor. A variable above a channel's data class renders its default or
          nothing on that channel. Lists insert the count of items, up to the limit shown.
        </InfoNote>
      </div>
      {variables.length === 0 ? (
        <div className="space-y-1 text-sm text-secondary">
          <p>{eventType === ANY_EVENT ? 'No variables are shared by all events' : 'This event does not expose template variables yet'}</p>
          <p className="text-xs text-tertiary">
            {eventType === ANY_EVENT ? 'Use plain text or choose a specific event to see its variables.' : 'You can still write plain text.'}
          </p>
        </div>
      ) : (
        <>
          <Input type="search" aria-label="Search variables" placeholder="Search variables or data classes" value={query} onChange={(event) => setQuery(event.target.value)} />
          <p className="text-xs font-medium text-secondary">Insert into {target}</p>
          {matches.length === 0 && <p role="status" className="text-sm text-tertiary">No matching variables</p>}
          <ul className="flex flex-wrap gap-2" aria-label="Template variables">
            {matches.map((variable) => (
              <li key={variable.name} className="min-w-0 max-w-full">
                <Tooltip
                  title={variable.description || variable.name}
                  description={`${CLASS_INFO[variable.class] ?? `Class: ${variable.class}.`}${variable.list_cap > 0 ? ` A list of at most ${variable.list_cap} items.` : ''}`}
                >
                  <TooltipTrigger
                    isDisabled={disabled}
                    aria-label={`Insert ${variable.list_cap > 0 ? 'count of ' : ''}${variable.name}`}
                    onPress={() => onInsert(variable.list_cap > 0 ? `{{count .${variable.name}}}` : `{{.${variable.name}}}`)}
                    className="inline-flex min-h-10 max-w-full flex-wrap items-center gap-1.5 rounded-lg border border-secondary bg-primary px-2.5 py-1.5 text-xs text-primary shadow-xs hover:bg-secondary disabled:opacity-50 focus-visible:ring-2 focus-visible:ring-brand/60"
                  >
                    <span className="wrap-anywhere font-mono">{variable.name}</span>
                    <Badge type="pill-color" size="sm" color={variable.class === 'detail' ? 'error' : variable.class === 'summary' ? 'warning' : 'gray'}>
                      {variable.class}
                    </Badge>
                    {variable.list_cap > 0 && <span className="text-tertiary">Count ≤ {variable.list_cap}</span>}
                  </TooltipTrigger>
                </Tooltip>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  )
}
