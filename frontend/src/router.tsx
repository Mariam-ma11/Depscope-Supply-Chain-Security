import { useSyncExternalStore, type AnchorHTMLAttributes, type MouseEvent } from 'react'

const changed = 'depscope:navigate'

function subscribe(f: () => void) {
  addEventListener('popstate', f)
  addEventListener(changed, f)
  return () => {
    removeEventListener('popstate', f)
    removeEventListener(changed, f)
  }
}

export const useLocation = () => new URL(useSyncExternalStore(subscribe, () => location.href))

export function go(to: string, options: { replace?: boolean; keepScroll?: boolean } = {}) {
  const next = new URL(to, location.href)
  if (options.replace) history.replaceState(null, '', next)
  else history.pushState(null, '', next)
  dispatchEvent(new Event(changed))
  if (next.hash) requestAnimationFrame(() => document.getElementById(next.hash.slice(1))?.scrollIntoView())
  else if (!options.keepScroll) scrollTo(0, 0)
}

export function Link({ href, onClick, ...rest }: AnchorHTMLAttributes<HTMLAnchorElement> & { href: string }) {
  const click = (e: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(e)
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return
    e.preventDefault()
    go(href)
  }
  return <a href={href} onClick={click} {...rest} />
}
