import { useState } from 'react'
import { post, useApi } from '../api'
import { t } from '../lang'
import { go, Link } from '../router'
import { amount, isLive, when } from '../text'
import type { ProjectRow, Scan } from '../types'
import { Loading, Notice, StatusTag, Tag } from '../ui'

export const useProjects = () => useApi<{ projects: ProjectRow[] }>('/projects', (d) => (d.projects.some((p) => p.last_scan && isLive(p.last_scan)) ? 2000 : false))

export function SampleButton({ name, label, className }: { name: string; label: string; className: string }) {
  const [state, setState] = useState('')
  const [busy, setBusy] = useState(false)
  const start = async () => {
    setBusy(true)
    try {
      const { scan } = await post<{ scan: Scan }>(`/samples/${name}/scans`)
      go('/scans/' + scan.id)
    } catch (e) {
      setState((e as Error).message)
      setBusy(false)
    }
  }
  return (
    <button className={className} onClick={start} disabled={busy}>
      {busy ? t('Starting…') : state || label}
    </button>
  )
}

export function ProjectsPage() {
  const { data, error } = useProjects()
  return (
    <div className="narrow wide">
      <div className="head">
        <div>
          <h1>{t('Your projects')}</h1>
          <p>{t('Open a project to see what to fix first.')}</p>
        </div>
        <Link className="btn" href="/new">
          {t('Scan a project')}
        </Link>
      </div>
      {error && <Notice kind="error">{error}</Notice>}
      {!data && !error && <Loading what={t('your projects')} />}
      {data?.projects.length === 0 && (
        <div className="empty box">
          <h2>{t('Nothing scanned yet')}</h2>
          <p>{t('Start with the sample, an online store that nobody updated since 2021. It shows how every kind of problem looks.')}</p>
          <SampleButton className="btn" name="storefront-api" label={t('Scan the sample project')} />
        </div>
      )}
      {!!data?.projects.length && (
        <ul className="plist">
          {data.projects.map((p) => (
            <li key={p.id}>
              <Link href={address(p)}>
                <span className="who">
                  <b>
                    <bdi>{p.name}</bdi>
                  </b>
                  <span>{p.sample ? t('Test project') : p.source === 'zip' ? t('ZIP file') : <bdi>{p.repository_url.replace('https://', '')}</bdi>}</span>
                </span>
                <span className="found">
                  <b>{found(p)[0]}</b>
                  <span>{found(p)[1]}</span>
                </span>
                <span className="last">{p.last_scan && t(isLive(p.last_scan) ? 'Started {0}' : 'Scanned {0}', when(p.last_scan.finished_at ?? p.last_scan.created_at))}</span>
                <span className="mark">
                  <Mark p={p} />
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

export const address = (p: ProjectRow) => (p.last_scan ? '/scans/' + p.last_scan.id : '/projects/' + p.id)

/** What the last scan found, in a few words. */
export function found(p: ProjectRow): [string, string] {
  const { last_scan: s, summary } = p
  if (!s) return ['', t('Not scanned yet')]
  if (!summary || isLive(s)) return ['', '']
  const urgent = (summary.totals_by_severity.CRITICAL ?? 0) + (summary.totals_by_severity.HIGH ?? 0)
  const total = Object.values(summary.totals_by_severity).reduce((a, b) => a + b, 0)
  if (total) return [amount(total, 'finding'), urgent ? t('{0} critical or high', urgent) : t('None critical or high')]
  return p.checked_count ? [t('Nothing found'), t('By the checks that finished')] : [t('Little could be checked'), t('Open it to see why')]
}

export function Mark({ p }: { p: ProjectRow }) {
  const { last_scan: s, summary } = p
  if (!s) return null
  // Nothing was found, but nothing could be compared either.
  if (s.status === 'completed' && summary?.level === 'NONE' && !p.checked_count) return <StatusTag status="partial" />
  return s.status === 'completed' && summary && summary.level !== 'NONE' && summary.level !== 'UNKNOWN' ? <Tag level={summary.level} /> : <StatusTag status={s.status} />
}
