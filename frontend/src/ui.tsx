import { useState, type ReactNode } from 'react'
import type { Category, Severity, Status, Urgency } from './types'
import { severityName, statusName, urgencyName } from './text'
import { t } from './lang'

export const Tag = ({ level, category }: { level: Severity; category?: Category }) =>
  category === 'lookalike' ? <span className="tag review">{t('Needs review')}</span> : <span className={`tag ${level.toLowerCase()}`}>{severityName[level]}</span>

export const Due = ({ when }: { when: Urgency }) => <span className={`due ${when}`}>{urgencyName[when]}</span>

export const StatusTag = ({ status }: { status: Status }) => <span className={`state ${status}`}>{statusName[status]}</span>

export function Notice({ kind = 'info', children }: { kind?: 'info' | 'error' | 'warn'; children: ReactNode }) {
  return (
    <div className={`notice ${kind}`} role={kind === 'error' ? 'alert' : undefined}>
      {children}
    </div>
  )
}

export const Loading = ({ what }: { what: string }) => (
  <p className="loading" role="status">
    {t('Loading {0}…', what)}
  </p>
)

export function Copy({ text }: { text: string }) {
  const [label, setLabel] = useState(t('Copy'))
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setLabel(t('Copied'))
    } catch {
      setLabel(t('Select the text to copy it'))
    }
    setTimeout(() => setLabel(t('Copy')), 2500)
  }
  return (
    <button className="link" onClick={copy}>
      {label}
    </button>
  )
}

export function Yes({ ok }: { ok: boolean }) {
  return (
    <svg className="yes" viewBox="0 0 26 26" role="img" aria-label={ok ? t('Yes') : t('No')}>
      <circle cx="13" cy="13" r="12" fill={ok ? '#0e8f7e' : '#d93a2b'} />
      <path d={ok ? 'M8 13.5l3.5 3.5L18.5 9.5' : 'M9 9l8 8M17 9l-8 8'} stroke="#fff" strokeWidth="2.6" fill="none" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}
