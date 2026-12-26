import { useCallback, useEffect, useRef, useState } from 'react'

/**
 * Width of an element, tracked with a ResizeObserver. A fixed viewBox made the
 * trend chart render 576px wide inside a 358px card at 390px viewport width, so
 * the most recent points fell outside the card.
 */
export function useMeasuredWidth<T extends HTMLElement>(fallback: number) {
  const ref = useRef<T>(null)
  const [width, setWidth] = useState(fallback)

  const measure = useCallback(() => {
    const next = ref.current?.clientWidth ?? 0
    if (next > 0) setWidth(next)
  }, [])

  useEffect(() => {
    measure()
    const element = ref.current
    if (!element) return
    if (typeof ResizeObserver === 'undefined') {
      window.addEventListener('resize', measure)
      return () => window.removeEventListener('resize', measure)
    }
    const observer = new ResizeObserver(measure)
    observer.observe(element)
    return () => observer.disconnect()
  }, [measure])

  return [ref, width] as const
}
