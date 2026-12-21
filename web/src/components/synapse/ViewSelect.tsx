import type { ReactNode } from 'react'

export function ViewSelect({ label, value, onChange, children }: {
  label: string
  value: string
  onChange: (value: string) => void
  children: ReactNode
}) {
  return (
    <label className="flex items-center gap-3 text-sm font-medium text-secondary @5xl:hidden">
      View
      <select
        aria-label={label}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className="h-11 min-w-0 flex-1 rounded-lg border border-secondary bg-primary px-3 text-sm font-semibold text-primary shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/60"
      >
        {children}
      </select>
    </label>
  )
}
