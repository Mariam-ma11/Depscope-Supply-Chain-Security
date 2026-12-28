import { useCallback, useEffect, useRef, useState } from 'react'
import { lang, t } from './lang'

const KEY = 'depscope-token'
let token = ''
const listeners = new Set<() => void>()

/** Reads the token from the address (#token=...) or from this browser tab. */
export function loadToken(): string {
  const fromLink = new URLSearchParams(location.hash.slice(1)).get('token')
  if (fromLink) {
    // The part after # is never sent to the server. It is removed from the address bar at once.
    history.replaceState(null, '', location.pathname + location.search)
    setToken(fromLink)
  } else {
    try {
      token = sessionStorage.getItem(KEY) ?? ''
    } catch {
      token = ''
    }
  }
  return token
}

export function setToken(value: string) {
  token = value
  try {
    if (value) sessionStorage.setItem(KEY, value)
    else sessionStorage.removeItem(KEY)
  } catch {
    // Private windows can refuse storage. The token then lives only in memory.
  }
  listeners.forEach((f) => f())
}

export const getToken = () => token
export function onToken(f: () => void) {
  listeners.add(f)
  return () => void listeners.delete(f)
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message)
  }
}

async function send(path: string, init: RequestInit = {}): Promise<Response> {
  let res: Response
  try {
    res = await fetch('/api' + path, { ...init, headers: { Authorization: 'Bearer ' + token, 'X-Language': lang, ...init.headers } })
  } catch {
    throw new ApiError(t('DEPSCOPE is not running. Start it again, then reload this page.'), 0)
  }
  if (res.ok) return res
  if (res.status === 401 && token) setToken('')
  const body = (await res.json().catch(() => null)) as { error?: string } | null
  throw new ApiError(body?.error ?? t('Something went wrong on the server. Try again.'), res.status)
}

/** Asks the server whether a token is right, before it is kept. */
export async function tryToken(value: string) {
  await send('/status', { headers: { Authorization: 'Bearer ' + value } })
  setToken(value)
}

export async function get<T>(path: string): Promise<T> {
  return (await send(path)).json() as Promise<T>
}

export async function post<T>(path: string, body?: unknown): Promise<T> {
  const form = body instanceof FormData
  const res = await send(path, {
    method: 'POST',
    body: form ? body : body === undefined ? undefined : JSON.stringify(body),
    headers: form || body === undefined ? {} : { 'Content-Type': 'application/json' },
  })
  return res.json() as Promise<T>
}

export async function patch<T>(path: string, body: unknown): Promise<T> {
  return (await send(path, { method: 'PATCH', body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' } })).json() as Promise<T>
}

export async function remove(path: string): Promise<void> {
  await send(path, { method: 'DELETE' })
}

/** Downloads a protected file. The token travels in a header, never in the address. */
export async function download(path: string) {
  const res = await send(path)
  const name = /filename="?([^";]+)/.exec(res.headers.get('Content-Disposition') ?? '')?.[1] ?? 'depscope'
  const link = document.createElement('a')
  link.href = URL.createObjectURL(await res.blob())
  link.download = name
  document.body.append(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(link.href), 60_000)
}

export interface Loaded<T> {
  data: T | null
  error: string
  reload: () => void
}

/** Loads a path and repeats it while `every` returns a number of milliseconds. */
export function useApi<T>(path: string | null, every?: (data: T) => number | false): Loaded<T> {
  const [state, setState] = useState<{ path: string | null; data: T | null; error: string }>({ path, data: null, error: '' })
  const [turn, setTurn] = useState(0)
  const repeat = useRef(every)
  repeat.current = every
  useEffect(() => {
    if (!path) return
    let live = true
    let timer = 0
    const load = () =>
      get<T>(path).then(
        (data) => {
          if (!live) return
          setState({ path, data, error: '' })
          const wait = repeat.current?.(data)
          if (wait) timer = window.setTimeout(load, wait)
        },
        (e: Error) => {
          if (!live) return
          setState((s) => ({ path, data: s.path === path ? s.data : null, error: e.message }))
          if (repeat.current && e instanceof ApiError && e.status === 0) timer = window.setTimeout(load, 3000)
        },
      )
    void load()
    return () => {
      live = false
      clearTimeout(timer)
    }
  }, [path, turn])
  const reload = useCallback(() => setTurn((n) => n + 1), [])
  const current = state.path === path
  return { data: current ? state.data : null, error: current ? state.error : '', reload }
}

/** Creates the project when it is new, starts a scan, and returns the scan's identifier. */
export async function startScan(x: { repo: string; file: File | null; branch?: string; image?: string; name?: string }): Promise<string> {
  let answer: { scan: { id: string } }
  if (x.file) {
    const body = new FormData()
    body.set('name', x.name ?? '')
    body.set('image_reference', x.image ?? '')
    body.set('authorized', 'true')
    body.set('file', x.file)
    answer = await post('/projects/zip', body)
  } else {
    answer = await post('/projects', { repository_url: x.repo, default_branch: x.branch ?? '', image_reference: x.image ?? '', authorized: true, scan: true })
  }
  return answer.scan.id
}
