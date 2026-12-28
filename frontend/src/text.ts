import { rtl, t } from './lang'
import type { Category, Item, Scan, Severity, Status, Task, Urgency } from './types'

/** A number with its noun. */
export const amount = (n: number, one: string, many = one + 's') => t(`{0:${one}|${many}}`, n)

export const severityName: Record<Severity, string> = { CRITICAL: t('Critical'), HIGH: t('High'), MEDIUM: t('Medium'), LOW: t('Low'), UNKNOWN: t('Unknown') }
export const severities: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']

export const categoryName: Record<Category, string> = {
  vulnerability: t('Vulnerability'),
  malicious: t('Malicious package'),
  lookalike: t('Look-alike name'),
  secret: t('Secret'),
  container: t('Container'),
  misconfiguration: t('Image setting'),
}

export const urgencyName: Record<Urgency, string> = { today: t('Today'), week: t('This week'), month: t('This month'), later: t('Later') }
export const urgencies: Urgency[] = ['today', 'week', 'month', 'later']

export const scannerName: Record<Task['scanner'], string> = { 'osv-scanner': 'OSV-Scanner', syft: 'Syft', gitleaks: 'Gitleaks', trivy: 'Trivy' }
export const checkName: Record<Task['scanner'], string> = { 'osv-scanner': t('Dependencies'), syft: t('Components'), gitleaks: t('Secrets'), trivy: t('Container image') }

export const statusName: Record<Status, string> = {
  pending: t('Waiting'),
  running: t('Scanning'),
  completed: t('Finished'),
  partial: t('Not fully checked'),
  failed: t('Failed'),
  skipped: t('Not run'),
}

export const isLive = (s: { status: Status }) => s.status === 'pending' || s.status === 'running'

export function when(iso: string | null): string {
  if (!iso) return ''
  const date = new Date(iso)
  const minutes = Math.round((Date.now() - date.getTime()) / 60_000)
  if (minutes < 1) return t('just now')
  if (minutes < 60) return t('{0} ago', amount(minutes, 'minute'))
  const time = date.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })
  if (date.toDateString() === new Date().toDateString()) return t('today at {0}', time)
  return t('{0} at {1}', date.toLocaleDateString(rtl ? 'ar-EG-u-nu-latn' : 'en-GB', { day: 'numeric', month: 'long', year: 'numeric' }), time)
}

export function took(s: { started_at: string | null; finished_at: string | null }): string {
  if (!s.started_at || !s.finished_at) return ''
  const n = Math.max(1, Math.round((+new Date(s.finished_at) - +new Date(s.started_at)) / 1000))
  return n < 90 ? amount(n, 'second') : amount(Math.round(n / 60), 'minute')
}

export function origin(s: Scan): string {
  if (s.trigger === 'pull_request') return t('Pull request #{0}', String(s.pull_request_number))
  if (s.trigger === 'push') return t('Push to the main branch')
  return t('Started by hand')
}

export function likelihood(i: Item, mode: string): string {
  if (i.category === 'secret') return t('Anyone who can read the code can use it')
  if (i.category === 'malicious') return t('It is harmful by design')
  if (i.category === 'lookalike' || i.category === 'misconfiguration') return t('Not measured')
  if (i.epss_score === null) return mode === 'severity_only' ? t('Not available right now') : t('No score published')
  const p = Math.round(i.epss_score * 100)
  if (i.epss_score >= 0.088) return t('Likely, {0}% in the next 30 days', p)
  return i.epss_score < 0.01 ? t('Unlikely, less than 1% in the next 30 days') : t('Unlikely, {0}% in the next 30 days', p)
}

/** The version that solves a problem. A harmful release can also be answered with an older one. */
export function fixedIn(v: string): string {
  if (v === 'latest') return t('the newest version')
  return v.startsWith('<') ? t('before {0}', v.slice(1)) : v
}
