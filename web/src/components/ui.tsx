import * as RSelect from '@radix-ui/react-select'
import { Check, ChevronDown, HelpCircle, InfoCircle, Loading01 } from '@untitledui/icons'
import { Tooltip, TooltipTrigger } from './base/tooltip/tooltip'
import { cloneElement, isValidElement, useId, useRef, useState, type ButtonHTMLAttributes, type ComponentType, type InputHTMLAttributes, type ReactElement, type ReactNode } from 'react'
import { sevSoft, VERDICT_STYLE } from '../lib/severity'
import type { Severity, Verdict } from '../lib/types'

export function cn(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ')
}

// ---- Button ----

type ButtonVariant = 'primary' | 'secondary' | 'secondary-color' | 'ghost' | 'danger'

const BTN: Record<ButtonVariant, string> = {
  primary: 'bg-brand-solid text-primary_on-brand shadow-xs hover:bg-brand-solid_hover',
  'secondary-color': 'bg-brand-primary_alt text-brand-secondary shadow-xs ring-1 ring-inset ring-brand/25 hover:ring-brand',
  secondary: 'border border-secondary bg-primary text-primary shadow-xs hover:bg-secondary hover:border-primary',
  ghost: 'text-tertiary hover:bg-secondary hover:text-primary',
  danger: 'bg-critical text-criticalfg shadow-sm hover:brightness-110',
}

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant
  loading?: boolean
}

export function Button({ variant = 'primary', loading, className, children, disabled, ...rest }: ButtonProps) {
  return (
    <button
      className={cn(
        'inline-flex select-none items-center justify-center gap-2 rounded-lg px-3.5 py-2 text-sm font-semibold transition duration-150',
        'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/60 focus-visible:ring-offset-2',
        'disabled:pointer-events-none disabled:opacity-50',
        BTN[variant],
        className,
      )}
      disabled={loading || disabled}
      {...rest}
    >
      {loading && <Loading01 className="size-4 animate-spin" />}
      {children}
    </button>
  )
}

// ---- Card ----

export function Card({
  title,
  actions,
  bodyClass,
  className,
  titleClassName,
  titleId,
  titleTabIndex,
  children,
}: {
  title?: ReactNode
  actions?: ReactNode
  bodyClass?: string
  className?: string
  titleClassName?: string
  titleId?: string
  titleTabIndex?: number
  children: ReactNode
}) {
  return (
    <section className={cn('rounded-xl border border-secondary bg-primary shadow-xs', className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-secondary px-6 py-4">
          <h2 id={titleId} tabIndex={titleTabIndex} className={cn('text-sm font-semibold text-primary', titleClassName)}>{title}</h2>
          {actions}
        </header>
      )}
      <div className={cn('p-6', bodyClass)}>{children}</div>
    </section>
  )
}

// ---- Badges ----

export function SevBadge({ sev }: { sev: Severity }) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-semibold uppercase tracking-wide ring-1 ring-inset',
        sevSoft[sev],
      )}
    >
      {sev}
    </span>
  )
}

export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  const v = VERDICT_STYLE[verdict]
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-semibold ring-1 ring-inset',
        v.soft,
      )}
    >
      <span className={cn('size-1.5 rounded-full', v.dot)} />
      {v.label}
    </span>
  )
}

export function KevBadge() {
  return (
    <span
      title="CISA Known Exploited Vulnerability – actively exploited in the wild"
      className="inline-flex items-center rounded-md bg-critical/15 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wide text-critical ring-1 ring-inset ring-critical/30"
    >
      KEV
    </span>
  )
}

export function Pill({ children, className }: { children: ReactNode; className?: string }) {
  const hasTextClass = className?.includes('text-')
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md bg-secondary px-2 py-0.5 text-xs font-medium',
        !hasTextClass && 'text-tertiary',
        className,
      )}
    >
      {children}
    </span>
  )
}

export function InfoNote({ label, children }: { label: string; children: ReactNode }) {
  const id = useId()
  return (
    <span className="inline-flex">
    <Tooltip title={label} description={children} placement="top">
      <TooltipTrigger aria-label={label} aria-describedby={id} className="inline-flex min-h-6 min-w-6 items-center justify-center rounded-full text-quaternary hover:text-primary focus-visible:ring-2 focus-visible:ring-brand/60">
        <InfoCircle className="size-3.5" aria-hidden="true" />
      </TooltipTrigger>
    </Tooltip>
    <span id={id} className="sr-only">{children}</span>
    </span>
  )
}

// ---- Inputs ----

export function Input({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={cn(
        'input-inset w-full rounded-lg border border-secondary bg-secondary px-3.5 py-2.5 text-sm text-primary outline-none transition-colors',
        'placeholder:text-quaternary focus:border-brand focus:ring-2 focus:ring-brand/40',
        className,
      )}
      {...rest}
    />
  )
}

export function Field({
  label,
  hint,
  htmlFor,
  children,
}: {
  label: string
  hint?: string
  htmlFor?: string
  children: ReactNode
}) {
  const generated = useId()
  const controlId = htmlFor ?? generated
  // The control is associated by id rather than by being wrapped, because the hint's tooltip
  // trigger is a button and a <label> that wraps a button labels the button too: every
  // getByLabelText for such a field matched two elements, and a click on the icon would have
  // activated the input. The id is supplied here when the caller did not set one.
  const hintId = `${controlId}-hint`
  // Only when this generated the id. A caller that passed htmlFor has wired the association to a
  // control of its own, and the child here may be a wrapper rather than the control: putting the
  // id on that wrapper made it collide with the real input's id, and the label then pointed at a
  // div. Left alone, the caller's own wiring keeps working.
  const control =
    htmlFor === undefined && isValidElement(children) && (children.props as { id?: string }).id === undefined
      ? cloneElement(children as ReactElement<{ id?: string; 'aria-describedby'?: string }>, {
          id: controlId,
          'aria-describedby': hint === undefined ? undefined : hintId,
        })
      : children
  return (
    <div className="min-w-0 space-y-1.5 [&>button[role=combobox]]:w-full">
      {/* The hint sits beside the label, not under the control. Below it, a field carrying a note
          was taller than the fields next to it, so a row of inputs aligned to its bottom edge no
          longer lined up: on the relationship form the imported-reference box sat visibly above
          the two cycle-id boxes purely because it had one. It also read as fine print. */}
      <div className="flex items-center gap-1">
        <label htmlFor={controlId} className="block text-[11px] font-semibold uppercase tracking-wider text-tertiary">
          {label}
        </label>
        {hint && (
          <>
            {/* The icon is a pointer affordance only. The hint reaches assistive technology through
                the control's aria-describedby below, which is the field it belongs to, so giving
                this button its own accessible name would put the same text on screen twice and
                make every getByLabelText for the field match the button as well. */}
            {/* excludeFromTabOrder keeps the trigger out of the tab order as well as out of the
                accessibility tree. A focusable element inside aria-hidden is a WAI-ARIA violation:
                a keyboard user lands on a control that reports no name and no role. Reaching the
                field already announces the hint through aria-describedby below. */}
            <span aria-hidden="true" className="inline-flex">
              <Tooltip title={hint} placement="top">
                <TooltipTrigger excludeFromTabOrder className="inline-flex items-center justify-center rounded text-quaternary hover:text-secondary">
                  <HelpCircle className="size-3.5" aria-hidden="true" />
                </TooltipTrigger>
              </Tooltip>
            </span>
            <span id={hintId} className="sr-only">
              {hint}
            </span>
          </>
        )}
      </div>
      {control}
    </div>
  )
}

// ---- Select (custom dropdown – Radix, styled with design tokens) ----

export type SelectOption = { value: string; label: ReactNode }

export function Select({
  id,
  value,
  onValueChange,
  options,
  ariaLabel,
  ariaDescribedBy,
  disabled,
  size = 'md',
  className,
  placeholder,
}: {
  id?: string
  value: string
  onValueChange: (value: string) => void
  options: SelectOption[]
  ariaLabel?: string
  ariaDescribedBy?: string
  disabled?: boolean
  size?: 'sm' | 'md'
  className?: string
  placeholder?: string
}) {
  const trigger = useRef<HTMLButtonElement>(null)
  const [open, setOpen] = useState(false)
  // Resolve on each open render so content mounts inside the current dialog immediately.
  const portalContainer = trigger.current?.closest<HTMLElement>('[role="dialog"]') ?? undefined
  return (
    <RSelect.Root value={value} onValueChange={onValueChange} disabled={disabled} open={open} onOpenChange={setOpen}>
      <RSelect.Trigger
        ref={trigger}
        id={id}
        aria-label={ariaLabel}
        aria-describedby={ariaDescribedBy}
        className={cn(
          'input-inset group inline-flex min-w-0 max-w-full items-center justify-between gap-2 rounded-lg border border-secondary bg-secondary text-left text-primary transition-colors [&>span:first-child]:truncate',
          size === 'sm' ? 'h-8 px-2.5 text-xs' : 'h-10 px-3 text-sm',
          'hover:border-secondarystrong focus-visible:border-brand focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/40 focus-visible:ring-offset-2 focus-visible:ring-offset-bg',
          'disabled:cursor-not-allowed disabled:opacity-50',
          className,
        )}
      >
        <RSelect.Value placeholder={placeholder || "Select an option"} />
        <RSelect.Icon asChild>
          <ChevronDown className="size-4 shrink-0 text-tertiary transition-transform duration-150 group-data-[state=open]:rotate-180" />
        </RSelect.Icon>
      </RSelect.Trigger>
      <RSelect.Portal container={portalContainer}>
        <RSelect.Content
          position="popper"
          sideOffset={6}
          className="z-50 max-h-[var(--radix-select-content-available-height)] max-w-[var(--radix-select-content-available-width)] min-w-[var(--radix-select-trigger-width)] overflow-hidden rounded-lg border border-secondary bg-primary p-1 shadow-lg wrap-anywhere"
        >
          <RSelect.Viewport className="overflow-y-auto">
            {options.map((o) => (
              <RSelect.Item
                key={o.value}
                value={o.value}
                className="relative flex cursor-pointer select-none items-center rounded-md py-1.5 pl-7 pr-3 text-sm text-primary outline-none transition-colors data-[highlighted]:bg-primary_hover data-[disabled]:opacity-50"
              >
                <RSelect.ItemIndicator className="absolute left-2 inline-flex">
                  <Check className="size-3.5 text-brand" />
                </RSelect.ItemIndicator>
                <RSelect.ItemText>{o.label}</RSelect.ItemText>
              </RSelect.Item>
            ))}
          </RSelect.Viewport>
        </RSelect.Content>
      </RSelect.Portal>
    </RSelect.Root>
  )
}

// ---- States ----

export function Spinner({ label, className }: { label?: string; className?: string }) {
  return (
    <div className={cn("flex items-center justify-center gap-2 py-10 text-sm text-tertiary", className)}>
      <Loading01 className="size-4 animate-spin" />
      {label ?? 'Loading…'}
    </div>
  )
}

export function EmptyState({
  icon: Icon,
  title,
  hint,
  action,
  titleAs: Title = 'p',
}: {
  icon: ComponentType<{ className?: string }>
  title: string
  hint?: string
  action?: ReactNode
  /**
   * Element for the title. A state that fills a whole route is the only thing on that screen, so
   * its title has to be the page heading: a <p> there leaves the document with no heading at all,
   * and a screen reader lands on a page it cannot name. Inside a card or a tab the surrounding
   * heading already names the surface, so the default stays a paragraph.
   */
  titleAs?: 'p' | 'h1' | 'h2' | 'h3'
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 rounded-xl border border-dashed border-secondary px-6 py-12 text-center">
      <div className="flex size-11 items-center justify-center rounded-full bg-secondary text-tertiary">
        <Icon className="size-5" />
      </div>
      <div>
        <Title className="text-sm font-medium text-primary">{title}</Title>
        {hint && <p className="mt-1 text-sm text-tertiary">{hint}</p>}
      </div>
      {action}
    </div>
  )
}

/**
 * A failed read or an unreadable record. The `high` token is tuned as a fill and reads at under
 * 3:1 as text on a light card, so the message uses its `hightext` pair, and long identifiers wrap
 * instead of running past a narrow screen.
 */
export function ErrorState({
  message,
  id,
  tabIndex,
  className,
}: {
  message: string
  id?: string
  tabIndex?: number
  className?: string
}) {
  return (
    <div
      id={id}
      tabIndex={tabIndex}
      role="alert"
      className={cn('rounded-lg border border-high/30 bg-high/10 px-4 py-3 text-sm text-hightext wrap-anywhere outline-none', className)}
    >
      {message}
    </div>
  )
}

/**
 * Says a refresh failed and that what follows is the last answer that did arrive.
 *
 * A failed refetch used to replace the content with an error, which threw away what the operator
 * was reading over a transient failure. Keeping the content is only honest if the screen says the
 * content is not current, which is what this is for. When there is nothing to keep, the screen
 * shows an ErrorState instead.
 */
export function StaleNotice({ message, className }: { message: string; className?: string }) {
  return (
    <div
      role="alert"
      className={cn('rounded-lg border border-high/30 bg-high/10 px-4 py-2 text-xs text-high', className)}
    >
      Could not refresh: {message}. Showing the last result that loaded.
    </div>
  )
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('animate-pulse rounded bg-secondary motion-reduce:animate-none', className)} />
}
