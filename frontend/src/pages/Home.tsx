import { useEffect, useRef, useState, type FormEvent } from 'react'
import { startScan } from '../api'
import reportAr from '../assets/report-ar.webp'
import reportEn from '../assets/report-en.webp'
import stepsAr from '../assets/steps-ar.webp'
import stepsEn from '../assets/steps-en.webp'
import { Cube } from '../Cube'
import { lang, t } from '../lang'
import { go, Link } from '../router'
import { Notice, Yes } from '../ui'
import { address, found, Mark, SampleButton, useProjects } from './Projects'

const rest = { mode: 'rest' as const, steps: [] }

/** The first screen is the tool. Scrolling down tells what it does. The working pages are separate. */
export function Home({ signedIn }: { signedIn: boolean }) {
  return (
    <>
      <Story signedIn={signedIn} />
      <section className="part wide">
        <div>
          <h2>{t('A report that everyone can read')}</h2>
          <p>{t('Download the result of the scan as a PDF, in English or Arabic.')}</p>
        </div>
        <div className="papers">
          <figure>
            <img src={lang === 'ar' ? reportAr : reportEn} width={1040} height={1471} alt={t('The first page of a DEPSCOPE report')} loading="lazy" />
            <figcaption>
              <b>{t('The first page is for everyone')}</b>
              {t('What could happen, and what to do today.')}
            </figcaption>
          </figure>
          <figure>
            <img src={lang === 'ar' ? stepsAr : stepsEn} width={1040} height={1471} alt={t('A page of steps in a DEPSCOPE report')} loading="lazy" />
            <figcaption>
              <b>{t('The next pages are for the developer')}</b>
              {t('Every step, with the exact change to make.')}
            </figcaption>
          </figure>
        </div>
      </section>
      <section className="part turned">
        <div>
          <h2>{t('Check the code before it is merged')}</h2>
          <p>{t('Connect a GitHub repository, and DEPSCOPE checks every pull request. If a check does not finish, DEPSCOPE says so clearly.')}</p>
          <Link className="btn quiet" href="/setup">
            {t('Connect GitHub')}
          </Link>
        </div>
        <figure className="gate">
          <Line ok={false} name={t('Dependencies')} text={t('One package is used in real attacks')} />
          <Line ok name={t('Secrets')} text={t('No password or key in the files')} />
          <Line ok name={t('Container image')} text={t('No known problem')} />
          <figcaption>{t('An example of a pull request that should wait.')}</figcaption>
        </figure>
      </section>
      <section className="end">
        <div className="cubebox">
          <Cube state={rest} />
        </div>
        <h2>{t('What is inside your software?')}</h2>
        {signedIn ? (
          <button className="btn" onClick={() => scrollTo(0, 0)}>
            {t('New scan')}
          </button>
        ) : (
          <Link className="btn" href="/projects">
            {t('Open DEPSCOPE')}
          </Link>
        )}
        <footer>{t('DEPSCOPE, a student project at Elsewedy University of Technology')}</footer>
      </section>
    </>
  )
}

function Line({ ok, name, text }: { ok: boolean; name: string; text: string }) {
  return (
    <div>
      <Yes ok={ok} />
      <p>
        <b>{name}</b>
        <span>{text}</span>
      </p>
    </div>
  )
}

function Story({ signedIn }: { signedIn: boolean }) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const story = useRef<HTMLElement>(null)
  useEffect(() => {
    let stop: (() => void) | undefined
    let gone = false
    import('../chain')
      .then(({ startChain }) => {
        if (!gone && canvas.current && story.current) stop = startChain(canvas.current, story.current)
      })
      // Without 3D graphics the texts follow each other on a plain page.
      .catch(() => {})
    return () => {
      gone = true
      stop?.()
    }
  }, [])
  return (
    <section className="story" ref={story}>
      <div className="stage">
        <canvas ref={canvas} aria-hidden="true" />
        <div className="slide first">
          <div className="panel">
            <h1>{t('Find the weak link in your software')}</h1>
            <p>{t('Your software is a chain of parts that other people made. DEPSCOPE checks every part, and shows you which one to fix first.')}</p>
            {signedIn ? (
              <Start />
            ) : (
              <Link className="btn" href="/projects">
                {t('Open DEPSCOPE')}
              </Link>
            )}
          </div>
          {signedIn && <Recent />}
        </div>
        <div className="slide">
          <div className="panel">
            <h2>{t('Each part brings more parts')}</h2>
            <p>{t('Your team chose a few packages, and those packages brought in the rest. DEPSCOPE lists every part and its version, including the ones that nobody on the team chose.')}</p>
          </div>
        </div>
        <div className="slide">
          <div className="panel">
            <h2>{t('Every part is checked')}</h2>
            <p>{t('Four scanners look for:')}</p>
            <ul>
              <li>{t('Known vulnerabilities')}</li>
              <li>{t('Passwords and keys left in the code')}</li>
              <li>{t('Problems in the container image')}</li>
              <li className="hot">{t('Malicious packages and look-alike names')}</li>
            </ul>
          </div>
        </div>
        <div className="slide">
          <div className="panel">
            <h2>{t('Start with the most important fix')}</h2>
            <div className="why">
              <b>{t('Update {0}', 'log4j-core')}</b>
              <span>{t('Critical, 10 out of 10')}</span>
              <span>{t('Used in real attacks')}</span>
              <span>{t('A fixed version is available')}</span>
            </div>
            <Link className="btn" href="/projects">
              {t('Your projects')}
            </Link>
          </div>
        </div>
      </div>
    </section>
  )
}

function Start() {
  const [file, setFile] = useState<File | null>(null)
  const [over, setOver] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  // A ZIP file can be dropped anywhere on the page.
  useEffect(() => {
    const hold = (e: DragEvent) => {
      e.preventDefault()
      setOver(true)
    }
    const away = (e: DragEvent) => e.relatedTarget === null && setOver(false)
    const drop = (e: DragEvent) => {
      e.preventDefault()
      setOver(false)
      const f = e.dataTransfer?.files[0]
      if (f) setFile(f)
    }
    addEventListener('dragover', hold)
    addEventListener('dragleave', away)
    addEventListener('drop', drop)
    return () => {
      removeEventListener('dragover', hold)
      removeEventListener('dragleave', away)
      removeEventListener('drop', drop)
    }
  }, [])

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = new FormData(e.currentTarget)
    const repo = String(form.get('repo') ?? '').trim()
    if (!file && !repo) return setError(t('Enter the address of the repository'))
    if (!form.get('authorized')) return setError(t('Confirm that you own this project or have permission to scan it'))
    setError('')
    setBusy(true)
    try {
      go('/scans/' + (await startScan({ repo, file })))
    } catch (x) {
      setError((x as Error).message)
      setBusy(false)
    }
  }
  return (
    <form className={`start${over ? ' over' : ''}`} onSubmit={submit} noValidate>
      <div className="scanbox">
        {file ? (
          <span className="file">
            <bdi>{file.name}</bdi>
            <button type="button" onClick={() => setFile(null)} aria-label={t('Remove the file')}>
              ×
            </button>
          </span>
        ) : (
          <input name="repo" aria-label={t('GitHub repository')} placeholder="github.com/your-team/project" autoComplete="off" spellCheck={false} />
        )}
        <button className="btn" disabled={busy}>
          {busy ? t('Starting…') : t('Scan it')}
        </button>
      </div>
      <label className="tick">
        <input type="checkbox" name="authorized" />
        <span>{t('I own this project, or I have permission to scan it.')}</span>
      </label>
      {error && <Notice kind="error">{error}</Notice>}
      <p className="ways">
        <label className="line">
          {t('Upload a ZIP file')}
          <input className="hide" type="file" accept=".zip,application/zip" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        </label>
        <Link className="line" href="/new">
          {t('More options')}
        </Link>
      </p>
      {over && <div className="dropping">{t('Drop the ZIP file here')}</div>}
    </form>
  )
}

function Recent() {
  const { data } = useProjects()
  if (!data) return <div className="recent" />
  const last = data.projects.slice(0, 3)
  return (
    <section className="recent" aria-label={t('Your projects')}>
      {last.map((p) => (
        <Link key={p.id} className="tile" href={address(p)}>
          <b>
            <bdi>{p.name}</bdi>
          </b>
          <span>{found(p).filter(Boolean)[0]}</span>
          <Mark p={p} />
        </Link>
      ))}
      {data.projects.length > 3 ? (
        <Link className="tile go" href="/projects">
          <b>{t('All projects')}</b>
          <span>{t('{0} in total', data.projects.length)}</span>
        </Link>
      ) : (
        <SampleButton className="tile go" name="storefront-api" label={t('Scan the sample project')} />
      )}
    </section>
  )
}
