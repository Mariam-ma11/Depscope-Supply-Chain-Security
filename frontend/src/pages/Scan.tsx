import { useEffect, useMemo, useRef, useState } from 'react'
import { download, post, useApi } from '../api'
import { go, Link, useLocation } from '../router'
import { categoryName, checkName, isLive, amount, fixedIn, likelihood, origin, scannerName, severities, severityName, took, when } from '../text'
import type { Category, Component, Finding, Item, Overview, Scan, ScanDetail } from '../types'
import { ScanHero } from './ScanHero'
import { Copy, Due, Loading, Notice, StatusTag, Tag } from '../ui'
import { t } from '../lang'

const views = ['fix', 'findings', 'components', 'report'] as const
type View = (typeof views)[number]

// On a narrow screen the tabs scroll sideways, so bring the open one into view without moving the page.
function showTab(nav: HTMLElement | null) {
  const open = nav?.querySelector('[aria-current]')
  if (!nav || !open || nav.scrollWidth <= nav.clientWidth) return
  const a = nav.getBoundingClientRect()
  const b = open.getBoundingClientRect()
  if (b.left < a.left) nav.scrollBy(b.left - a.left - 20, 0)
  else if (b.right > a.right) nav.scrollBy(b.right - a.right + 20, 0)
}

export function ScanPage({ id }: { id: string }) {
  const { data, error } = useApi<ScanDetail>(`/scans/${id}`, (d) => (isLive(d.scan) ? 1000 : false))
  const wanted = useLocation().searchParams.get('view') as View
  const view = views.includes(wanted) ? wanted : 'fix'
  const ready = data && !isLive(data.scan) && data.summary ? id : null
  const items = useApi<{ items: Item[]; overview: Overview }>(ready && `/scans/${ready}/fix-first`)
  const [problem, setProblem] = useState('')
  const [chosen, setChosen] = useState(0)
  const watched = useRef('')
  useEffect(() => setChosen(0), [id])

  if (error && !data) return <Notice kind="error">{error}</Notice>
  if (!data) return <Loading what={t('the scan')} />
  const { scan, project, tasks, summary } = data
  const live = isLive(scan)
  if (live) watched.current = scan.id
  // An old scan opens on its result, not on the scanning picture.
  if (ready && !items.data && !items.error && watched.current !== scan.id) return <Loading what={t('the results')} />
  const total = Object.values(summary?.totals_by_severity ?? {}).reduce((a, b) => a + b, 0)
  const names: Record<View, [string, number | null]> = {
    fix: [t('Fix First'), items.data?.items.length ?? null],
    findings: [t('All findings'), summary ? total : null],
    components: [t('Components'), summary ? data.component_count : null],
    report: [t('Report'), null],
  }
  const again = async () => {
    setProblem('')
    try {
      const r = await post<{ scan: Scan }>(`/projects/${project.id}/scans`)
      go('/scans/' + r.scan.id)
    } catch (e) {
      setProblem((e as Error).message)
    }
  }
  const upload = project.source === 'zip' && !project.sample

  const list = items.data?.items ?? []
  const pick = (i: number) => {
    setChosen(i)
    if (view !== 'fix') go('?view=fix', { replace: true, keepScroll: true })
    requestAnimationFrame(() => document.getElementById(innerWidth <= 980 ? 'detail' : 'results')?.scrollIntoView({ behavior: 'smooth' }))
  }
  const meta = [
    live ? t('Scan in progress') : took(scan) ? t('Scanned {0}, in {1}', when(scan.finished_at), took(scan)) : t('Scanned {0}', when(scan.finished_at)),
    scan.trigger !== 'manual' && origin(scan),
    scan.commit_sha && t('Commit {0}', scan.commit_sha.slice(0, 7)),
  ]
    .filter(Boolean)
    .join('. ')

  return (
    <>
      <ScanHero
        detail={data}
        live={live}
        waiting={Boolean(ready && !items.data && !items.error)}
        items={list}
        overview={items.data?.overview ?? null}
        meta={meta}
        pick={pick}
        openReport={() => {
          go('?view=report', { replace: true, keepScroll: true })
          requestAnimationFrame(() => document.getElementById('results')?.scrollIntoView({ behavior: 'smooth' }))
        }}
        action={
          live ? null : upload ? (
            <Link className="btn quiet small" href={'/projects/' + project.id}>
              {t('Scan a new version')}
            </Link>
          ) : (
            <button className="btn quiet small" onClick={again}>
              {t('Scan again')}
            </button>
          )
        }
      />
      <div className="work" id="results">
        {problem && <Notice kind="error">{problem}</Notice>}
        {scan.error_message && (
          <Notice kind={scan.status === 'failed' ? 'error' : 'warn'}>
            <b>{scan.error_message}</b>
            {tasks
              .filter((t) => t.status === 'failed')
              .map((t) => (
                <p key={t.id}>
                  {checkName[t.scanner]}: {t.error_message}
                </p>
              ))}
          </Notice>
        )}
        {summary?.ranking_note && <Notice kind="warn">{summary.ranking_note}</Notice>}
        {items.error && <Notice kind="error">{items.error}</Notice>}
        {ready && items.data && (
          <nav className="tabs" ref={showTab} aria-label={t('Scan results')}>
            {views.map((v) => (
              <button key={v} aria-current={v === view ? 'page' : undefined} onClick={() => go(`?view=${v}`, { replace: true, keepScroll: true })}>
                {names[v][0]}
                {names[v][1] !== null && <b>{names[v][1]!.toLocaleString('en')}</b>}
              </button>
            ))}
            <Link href={'/projects/' + project.id}>{t('Scan history')}</Link>
          </nav>
        )}
        {ready && items.data && view === 'fix' && <FixFirst items={list} detail={data} chosen={chosen} pick={pick} />}
        {ready && view === 'findings' && <Findings id={id} />}
        {ready && view === 'components' && <Components id={id} />}
        {ready && view === 'report' && <Report detail={data} actions={list.length} />}
      </div>
    </>
  )
}

function FixFirst({ items, detail, chosen, pick: choose }: { items: Item[]; detail: ScanDetail; chosen: number; pick: (i: number) => void }) {
  const [all, setAll] = useState(false)
  const shown = all || chosen >= 20 ? items : items.slice(0, 20)
  const item = items[chosen] ?? items[0]
  if (!item) return <p className="lead">{t('There is nothing to fix. Scan again after you change the code, because new problems are published every day.')}</p>
  const count = (list: Item[]) => list.reduce((n, x) => n + x.count, 0)
  const tools = count(items.filter((x) => x.dev_only))
  return (
      <div className="split">
        <div>
          <h2>{t('What to fix first')}</h2>
          <p className="lead">{t('Start with number 1. Click a step to see what it means and how to do it.')}</p>
          {tools > 0 && (
            <Notice>
              {t('{0} of {1:problem is|problems are} in tools that only build or test the project. They can affect the developers’ computers, but they are not part of the finished app.', tools, count(items))}
            </Notice>
          )}
          <ol className="order">
            {shown.map((x, i) => (
              <li key={x.key}>
                <button className={`${i ? '' : 'first'} ${i === chosen ? 'chosen' : ''}`} aria-pressed={i === chosen} onClick={() => choose(i)}>
                  <em>{x.rank}</em>
                  <span>
                    <b>{x.title}</b>
                    <span>{x.meaning}</span>
                  </span>
                  <Due when={x.urgency} />
                </button>
              </li>
            ))}
          </ol>
          {items.length > shown.length && (
            <button className="line more" onClick={() => setAll(true)}>
              {t('Show {0} more', items.length - shown.length)}
            </button>
          )}
        </div>
        <Detail item={item} mode={detail.summary?.ranking_mode ?? 'full'} />
      </div>
  )
}

function Detail({ item: i, mode }: { item: Item; mode: string }) {
  const fix = i.fix
  const known = i.category === 'vulnerability' || i.category === 'container'
  const steps =
    i.category === 'secret'
      ? [i.file_path, i.count > 1 ? t('line {0} and {1} more', i.line_number ?? 0, i.count - 1) : t('line {0}', i.line_number ?? 0), i.evidence]
      : i.category === 'container' || i.category === 'misconfiguration'
        ? [i.file_path, ...(i.package_name ? [`${i.package_name} ${i.installed_version}`] : [])]
        : [...(i.file_path ? [i.file_path] : []), ...(i.path.length ? i.path : [`${i.package_name} ${i.installed_version}`])]
  return (
    <article className="detail box" id="detail" aria-live="polite">
      <Due when={i.urgency} />
      <h2>{i.title}</h2>
      <h3>{t('What could happen')}</h3>
      <p>{i.meaning}</p>
      <h3>{t('Why this label')}</h3>
      <p>{i.why}</p>
      <h3>{t('How to fix it')}</h3>
      <p>{fix.title}</p>
      <pre>{fix.code}</pre>
      {fix.note && <p className="help">{fix.note}</p>}
      <Copy text={fix.code} />
      <details>
        <summary>{t('Details for developers')}</summary>
        <p dir="auto">{i.summary || i.description}</p>
      <dl>
        <dt>{t('How severe?')}</dt>
        <dd>{i.category === 'lookalike' ? t('Not known yet') : i.cvss_score ? t('{0}, {1} out of 10', severityName[i.severity], i.cvss_score) : severityName[i.severity]}</dd>
        {known && (
          <>
            <dt>{t('Used in real attacks?')}</dt>
            <dd>{i.known_exploited ? t('Yes, listed by CISA') : mode === 'full' ? t('Not listed by CISA') : t('Not confirmed right now')}</dd>
          </>
        )}
        <dt>{t('Likely to be used?')}</dt>
        <dd>{likelihood(i, mode)}</dd>
        {known && (
          <>
            <dt>{t('Is there a fix?')}</dt>
            <dd>{i.fixed_version ? (i.key.startsWith('image-os|') ? t('Yes, in a newer image') : t('Yes, {0}', fixedIn(i.fixed_version))) : t('Not yet')}</dd>
          </>
        )}
        {i.dev_only && (
          <>
            <dt>{t('Where is it used?')}</dt>
            <dd>{t('Only to build or test, not in the finished app')}</dd>
          </>
        )}
        {i.count > 1 && (
          <>
            <dt>{t('What it solves')}</dt>
            <dd>{amount(i.count, 'finding')}</dd>
          </>
        )}
      </dl>
      <h3>{t('Where it is')}</h3>
      <div className="path" dir="ltr">
        {steps.map((s, n) => (
          <span key={n}>{s}</span>
        ))}
      </div>
      {i.advisories.length > 0 && (
        <>
          <h3>{i.category === 'secret' || i.category === 'misconfiguration' ? t('Found by the rule') : t('Published as')}</h3>
          <p className="refs">
            {i.advisories.map((a) => (
              <Advisory key={a} id={a} />
            ))}
          </p>
        </>
      )}
      </details>
    </article>
  )
}

function Advisory({ id }: { id: string }) {
  if (!/^(CVE|GHSA|MAL|PYSEC|GO)-/.test(id)) return <span>{id}</span>
  return (
    <a href={(id.startsWith('CVE-') ? 'https://nvd.nist.gov/vuln/detail/' : 'https://osv.dev/vulnerability/') + id} target="_blank" rel="noreferrer">
      {id}
    </a>
  )
}

function Findings({ id }: { id: string }) {
  const { data, error } = useApi<{ findings: Finding[] }>(`/scans/${id}/findings`)
  const [kind, setKind] = useState<Category | ''>('')
  const [level, setLevel] = useState('')
  const [count, setCount] = useState(100)
  useEffect(() => setCount(100), [kind, level])
  if (error) return <Notice kind="error">{error}</Notice>
  if (!data) return <Loading what={t('the findings')} />
  const kinds = (Object.keys(categoryName) as Category[]).filter((k) => data.findings.some((f) => f.category === k))
  const rows = data.findings.filter((f) => (!kind || f.category === kind) && (!level || f.severity === level))
  return (
    <section>
      <h2>{t('All findings')}</h2>
      <p className="lead">{t('Everything the scanners reported, before findings with the same fix are grouped.')}</p>
      {data.findings.length > 0 && (
        <div className="filters">
          {(['', ...kinds] as const).map((k) => (
            <button key={k} aria-pressed={k === kind} onClick={() => setKind(k)}>
              {k ? categoryName[k] : t('All')}
            </button>
          ))}
          <select aria-label={t('Severity')} value={level} onChange={(e) => setLevel(e.target.value)}>
            <option value="">{t('Every severity')}</option>
            {severities.map((s) => (
              <option key={s} value={s}>
                {severityName[s]}
              </option>
            ))}
          </select>
        </div>
      )}
      {rows.length === 0 ? (
        <p className="box empty">{data.findings.length ? t('No finding matches these filters.') : t('The checks found nothing.')}</p>
      ) : (
        <div className="table">
          <table>
            <thead>
              <tr>
                <th>{t('Finding')}</th>
                <th>{t('Type')}</th>
                <th>{t('Where')}</th>
                <th>{t('Fixed in')}</th>
                <th>{t('Severity')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, count).map((f) => (
                <tr key={f.id}>
                  <td>
                    {f.title || f.advisory_id}
                    {f.advisory_id && (
                      <small>
                        <Advisory id={f.advisory_id} />
                        {f.known_exploited && t(', used in real attacks')}
                        {f.dev_only && t(', development tool')}
                      </small>
                    )}
                  </td>
                  <td>{categoryName[f.category]}</td>
                  <td>
                    {f.package_name ? `${f.package_name} ${f.installed_version}` : f.file_path}
                    <small>{f.package_name ? f.file_path : f.line_number ? t('line {0}', f.line_number) : ''}</small>
                  </td>
                  <td>{fixedIn(f.fixed_version) || (f.category === 'vulnerability' || f.category === 'container' ? t('No fix yet') : '')}</td>
                  <td>
                    <Tag level={f.severity} category={f.category} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {rows.length > count && (
        <button className="line more" onClick={() => setCount(count + 200)}>
          {t('Show more ({0} left)', rows.length - count)}
        </button>
      )}
    </section>
  )
}

function Components({ id }: { id: string }) {
  const { data, error } = useApi<{ components: Component[] }>(`/scans/${id}/components`)
  const [query, setQuery] = useState('')
  const [only, setOnly] = useState(false)
  const [count, setCount] = useState(100)
  const [problem, setProblem] = useState('')
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase()
    return (data?.components ?? []).filter((c) => (!only || c.findings > 0) && `${c.name} ${c.version} ${c.ecosystem}`.toLowerCase().includes(q))
  }, [data, query, only])
  useEffect(() => setCount(100), [query, only])
  if (error) return <Notice kind="error">{error}</Notice>
  if (!data) return <Loading what={t('the components')} />
  return (
    <section>
      <div className="head tight">
        <div>
          <h2>{t('Components')}</h2>
          <p className="lead">{t('Every part found in the project, with its exact version and how it got there.')}</p>
        </div>
        <button className="btn quiet" onClick={() => download(`/scans/${id}/sbom`).catch((e: Error) => setProblem(e.message))}>
          {t('Download the inventory (SBOM)')}
        </button>
      </div>
      {problem && <Notice kind="error">{problem}</Notice>}
      <div className="filters">
        <button aria-pressed={!only} onClick={() => setOnly(false)}>
          {t('All')}
        </button>
        <button aria-pressed={only} onClick={() => setOnly(true)}>
          {t('With findings')}
        </button>
        <input type="search" aria-label={t('Search components')} placeholder={t('Search by name')} value={query} onChange={(e) => setQuery(e.target.value)} />
      </div>
      {rows.length === 0 ? (
        <p className="box empty">{data.components.length ? t('No component matches.') : t('No dependency files were found in this project.')}</p>
      ) : (
        <div className="table">
          <table>
            <thead>
              <tr>
                <th>{t('Name')}</th>
                <th>{t('Version')}</th>
                <th>{t('Source')}</th>
                <th>{t('How it got here')}</th>
                <th>{t('Status')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, count).map((c) => (
                <tr key={c.id}>
                  <td><bdi>{c.name}</bdi></td>
                  <td>{c.version || t('Not stated')}</td>
                  <td>{c.ecosystem}</td>
                  <td>
                    {c.is_direct === null ? t('Not known') : c.is_direct ? t('Chosen by the team') : t('Brought in by another part')}
                    {c.dependency_path.length > 1 && <small>{c.dependency_path.join(' > ')}</small>}
                  </td>
                  <td>
                    {c.flag === 'malicious' ? (
                      <span className="tag critical">{t('Malicious')}</span>
                    ) : c.flag === 'needs_review' ? (
                      <span className="tag review">{t('Needs review')}</span>
                    ) : c.findings ? (
                      <span className="tag high">{amount(c.findings, 'finding')}</span>
                    ) : (
                      c.version ? t('No known problem') : t('Not checked')
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {rows.length > count && (
        <button className="line more" onClick={() => setCount(count + 200)}>
          {t('Show more ({0} left)', rows.length - count)}
        </button>
      )}
    </section>
  )
}

function Report({ detail, actions }: { detail: ScanDetail; actions: number }) {
  const { scan, summary, tasks } = detail
  const [problem, setProblem] = useState('')
  const [busy, setBusy] = useState(false)
  if (!summary) return null
  const complete = scan.status === 'completed'
  const total = Object.values(summary.totals_by_severity).reduce((a, b) => a + b, 0)
  const save = async (path: string) => {
    setBusy(true)
    setProblem('')
    await download(path).catch((e: Error) => setProblem(e.message))
    setBusy(false)
  }
  return (
    <section>
      <h2>{t('Report')}</h2>
      <p className="lead">{t('The first page is written for everyone: how bad it is, what could happen, and what to do now. The next pages tell the developer exactly what to change. Secret values never appear in it.')}</p>
      {!complete && <Notice kind="warn">{t('A report is available only when every check has finished. Scan again to get one.')}</Notice>}
      {problem && <Notice kind="error">{problem}</Notice>}
      <div className="row">
        <button className="btn" disabled={!complete || busy} onClick={() => save(`/scans/${scan.id}/report.pdf`)}>
          {t('Download the report (PDF)')}
        </button>
        <button className="line" disabled={busy} onClick={() => save(`/scans/${scan.id}/sbom`)}>
          {t('Download the inventory (SBOM)')}
        </button>
      </div>
      <div className="counts">
        {severities.map((s) => (
          <div key={s} className={s.toLowerCase()}>
            <b>{summary.totals_by_severity[s] ?? 0}</b>
            <span>{severityName[s]}</span>
          </div>
        ))}
      </div>
      <p>
        {t('{0:finding|findings} in {1:component|components}, solved by {2:action|actions}.', total, detail.component_count, actions)}{' '}
        {summary.passed ? t('Nothing here should stop a merge.') : t('At least one finding should be fixed before merging.')}
        {summary.ranking_data_date && ' ' + t('Attack data: {0}.', summary.ranking_data_date)}
      </p>
      <h3>{t('What was checked')}</h3>
      <div className="table">
        <table>
          <thead>
            <tr>
              <th>{t('Check')}</th>
              <th>{t('Scanner')}</th>
              <th>{t('Scanner file')}</th>
              <th>{t('Result')}</th>
            </tr>
          </thead>
          <tbody>
            {tasks.map((x) => (
              <tr key={x.id}>
                <td>{checkName[x.scanner]}</td>
                <td dir="ltr">
                  {scannerName[x.scanner]} {x.scanner_version}
                </td>
                <td>{x.integrity_verified ? t('Verified before the scan') : x.status === 'skipped' ? t('Not used') : t('Not verified')}</td>
                <td>
                  <StatusTag status={x.status} />
                  <small>{x.error_message || x.note || (took(x) && t('Took {0}', took(x)))}</small>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}
