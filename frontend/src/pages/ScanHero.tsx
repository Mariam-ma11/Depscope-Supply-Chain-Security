import { useEffect, useState, type ReactNode } from 'react'
import { Cube } from '../Cube'
import type { CubeState } from '../cube'
import { amount, checkName, urgencies, urgencyName } from '../text'
import type { Category, Item, Overview, ScanDetail, Task } from '../types'
import { t } from '../lang'

const stories: [string, string][] = [
  [t('Eleven lines'), t('In 2016 one developer removed left-pad, a package of 11 lines. Builds broke at companies around the world.')],
  [t('Half a second'), t('In 2024 an engineer asked why logins took half a second longer. He found a hidden back door in the xz package.')],
  [t('One missing dash'), t('In 2017 a package named crossenv copied the name of cross-env, and stole passwords from people who typed it wrong.')],
  [t('Ten out of ten'), t('In December 2021 a flaw in Log4j got the highest score there is. Many teams did not know that they used it.')],
  [t('A new maintainer'), t('In 2018 a new maintainer took over the event-stream package and added code that targeted Bitcoin wallets.')],
]

export function result(x: Task, d: ScanDetail): string {
  if (x.status === 'pending') return t('Waiting')
  if (x.status === 'running') return t('Checking…')
  if (x.status === 'failed') return t('Did not finish')
  if (x.status === 'skipped') return t('No image was chosen')
  const c = d.summary?.totals_by_category
  if (!c) return t('Finished')
  const n = (...k: Category[]) => k.reduce((a, b) => a + (c[b] ?? 0), 0)
  switch (x.scanner) {
    case 'osv-scanner':
      return n('vulnerability', 'malicious') ? amount(n('vulnerability', 'malicious'), 'problem') : t('Nothing found')
    case 'syft':
      return d.component_count ? t('{0:part|parts} listed', d.component_count) : t('No dependency files found')
    case 'gitleaks':
      return n('secret') ? t('{0:value|values} found and hidden', n('secret')) : t('Nothing found')
    case 'trivy':
      return n('container', 'misconfiguration') ? amount(n('container', 'misconfiguration'), 'problem') : t('Nothing found')
  }
}

const icons: Record<Task['scanner'], ReactNode> = {
  'osv-scanner': <path d="M10 13a4 4 0 0 0 5.7.4l3-3a4 4 0 0 0-5.7-5.7l-1.5 1.5M14 11a4 4 0 0 0-5.7-.4l-3 3a4 4 0 0 0 5.7 5.7l1.5-1.5" />,
  syft: <path d="M12 3l8 4.5v9L12 21l-8-4.5v-9zM4.3 7.6L12 12l7.7-4.4M12 12v9" />,
  gitleaks: <path d="M14.5 9.5a4.5 4.5 0 1 0-3.6 4.4L13 16h2.5v2.5H18V21h3v-3.4l-6.9-6.9M9 8.6v.1" />,
  trivy: <path d="M3 7h18v11H3zM7.5 10.5v4M12 10.5v4M16.5 10.5v4" />,
}

function Checks({ detail }: { detail: ScanDetail }) {
  return (
    <ul className="checks">
      {detail.tasks.map((x) => (
        <li key={x.id} className={x.status}>
          <i>
            <svg viewBox="0 0 24 24" aria-hidden="true">
              {icons[x.scanner]}
            </svg>
          </i>
          <span>
            <b>{checkName[x.scanner]}</b>
            {result(x, detail)}
          </span>
        </li>
      ))}
    </ul>
  )
}

function Clock({ from }: { from: string }) {
  const [start] = useState(() => Math.min(Date.now(), +new Date(from)))
  const [now, setNow] = useState(Date.now())
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 500)
    return () => clearInterval(timer)
  }, [])
  const s = Math.max(0, Math.floor((now - start) / 1000))
  return (
    <span className="clock" aria-hidden="true">
      {Math.floor(s / 60)}:{String(s % 60).padStart(2, '0')}
    </span>
  )
}

function Story() {
  const [n, setN] = useState(() => Math.floor(Math.random() * stories.length))
  useEffect(() => {
    const timer = setTimeout(() => setN((n + 1) % stories.length), 9000)
    return () => clearTimeout(timer)
  }, [n])
  const [title, text] = stories[n]!
  return (
    <div className="tale" key={n}>
      <h2>{title}</h2>
      <p>{text}</p>
      <button className="line" onClick={() => setN((n + 1) % stories.length)}>
        {t('Next true story')}
      </button>
    </div>
  )
}

interface Props {
  detail: ScanDetail
  live: boolean
  items: Item[]
  overview: Overview | null
  waiting: boolean
  meta: string
  action: ReactNode
  pick: (step: number) => void
  openReport: () => void
}

/** The top of the scan page: the cube, and the answer when it is ready. */
export function ScanHero({ detail, live, items, overview: o, waiting, meta, action, pick, openReport }: Props) {
  const [caught, setCaught] = useState(0)
  const [over, setOver] = useState<{ step: number; x: number; y: number } | null>(null)
  const scanning = live || waiting
  const state: CubeState = { mode: scanning ? 'scan' : 'result', steps: items.map((i) => i.urgency) }
  const total = Object.values(detail.summary?.totals_by_severity ?? {}).reduce((a, b) => a + b, 0)
  const label = over && items[over.step]
  return (
    <section className={`hero ${scanning ? 'busy' : `done ${o?.level ?? 'none'}`}`}>
      <div className="cubebox">
        <Cube state={state} onCatch={() => setCaught((n) => n + 1)} onPick={pick} onHover={(step, x, y) => setOver(step === null ? null : { step, x, y })} />
        {label && (
          <p className="tip" style={{ left: over.x, top: over.y }}>
            <b>{urgencyName[label.urgency]}</b>
            {label.title}
          </p>
        )}
      </div>
      <div className="hero-in">
        <div className="owner">
          <div>
            <b><bdi>{detail.project.name}</bdi></b>
            <span>{meta}</span>
          </div>
          {action}
        </div>
        {scanning ? (
          <>
            <div className="say">
              <h1>{t('Opening every part')}</h1>
              <p>
                <Clock from={detail.scan.started_at ?? detail.scan.created_at} /> {' '}{t('Most projects take less than a minute. Large ones take a few.')}
              </p>
            </div>
            <div className="play">
              <p className="game">
                {caught ? <b>{t('{0:weak part|weak parts} fixed. Keep going.', caught)}</b> : t('While you wait, push the orange cubes back in. This is only a game. Your results come next.')}
              </p>
              <Story />
            </div>
          </>
        ) : (
          <div className="say" aria-live="polite">
            <h1>{o ? o.headline : t('There are no results for this scan')}</h1>
            {!o && <p>{t('Solve the problem below, then scan again.')}</p>}
            {o && total > 0 && (
              <p>
                {t('We checked {0:part|parts} and found {1:problem|problems}.', detail.checked_count, total)} {t('{0:step covers|steps cover} them all.', items.length)}
              </p>
            )}
            {o && <p>{o.text}</p>}
            {o?.unchecked && <p>{o.unchecked}</p>}
            {o && items.length > 0 && (
              <ul className="when">
                {urgencies.map((u, i) =>
                  o.counts[i] ? (
                    <li key={u} className={u}>
                      <b>{o.counts[i]}</b> {urgencyName[u].toLowerCase()}
                    </li>
                  ) : null,
                )}
              </ul>
            )}
            <p className="row">
              {o && detail.scan.status === 'completed' && (
                <button className="btn" onClick={openReport}>
                  {t('Get the PDF report')}
                </button>
              )}
              {items.length > 0 && <span className="hint">{t('The cubes that came out are the steps. Click one to open it.')}</span>}
            </p>
          </div>
        )}
        <Checks detail={detail} />
      </div>
    </section>
  )
}
