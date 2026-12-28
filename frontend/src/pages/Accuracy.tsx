import { useState } from 'react'
import { post, useApi } from '../api'
import { Link } from '../router'
import { amount, categoryName, when } from '../text'
import type { Evaluation } from '../types'
import { Loading, Notice, StatusTag, Yes } from '../ui'
import { t } from '../lang'

export function Accuracy() {
  const { data, error, reload } = useApi<{ evaluation: Evaluation | null }>('/evaluation', (d) => (d.evaluation?.state === 'running' ? 1500 : false))
  const [problem, setProblem] = useState('')
  const e = data?.evaluation
  const running = e?.state === 'running'
  const start = async () => {
    setProblem('')
    try {
      await post('/evaluation')
      reload()
    } catch (x) {
      setProblem((x as Error).message)
    }
  }
  return (
    <div className="narrow wide">
      <div className="head">
        <div>
          <h1>{t('Accuracy')}</h1>
          <p>{t('DEPSCOPE scans four test projects and compares the result with a written list of answers.')}</p>
        </div>
        <button className="btn" onClick={start} disabled={running || !data}>
          {running ? t('Testing…') : e ? t('Test again') : t('Start the test')}
        </button>
      </div>
      {(problem || error) && <Notice kind="error">{problem || error}</Notice>}
      {!data && !error && <Loading what={t('the last test')} />}
      {data && !e && (
        <div className="box empty">
          <h2>{t('Not tested on this computer yet')}</h2>
          <p>{t('The first project is an online store with problems planted on purpose. The second holds the dependency files of four real projects, with the answers of npm and PyPI. The third is clean. The last has old versions with well-known problems, and the same packages after the fix.')}</p>
        </div>
      )}
      {running && (
        <p className="lead" role="status">
          {t('The test projects are being scanned with the real scanners. This takes a few minutes the first time.')}
        </p>
      )}
      {e?.state === 'failed' && <Notice kind="error">{e.error}</Notice>}
      {e && !running && (
        <>
          <div className="score">
            <div>
              <b>{t('{0} of {1}', e.found, e.expected)}</b>
              <span>{t('known problems found')}</span>
            </div>
            <div>
              <b>{e.false_alarms}</b>
              <span>{t('false alarms')}</span>
            </div>
            <p>
              {t('Tested {0}, in {1}.', when(e.finished_at), amount(Math.max(1, Math.round(e.seconds)), 'second'))}{' '}
              {e.fixed > 0 && t('{0:fixed version was|fixed versions were} checked for false alarms too.', e.fixed)}{' '}
              {t('These numbers describe the test projects only. A real project can hold problems that nobody has published yet.')}
            </p>
          </div>
          {e.projects.map((p) => (
            <TestProject key={p.name} p={p} />
          ))}
        </>
      )}
    </div>
  )
}

type Tested = Evaluation['projects'][number]

function TestProject({ p }: { p: Tested }) {
  const old = p.checks.filter((c) => !c.absent)
  const fixed = p.checks.filter((c) => c.absent)
  return (
    <section>
      <div className="head tight">
        <div>
          <h2>
            <bdi>{p.name}</bdi>
          </h2>
          <p className="lead">
            {p.description}. <Link href={'/scans/' + p.scan_id}>{t('Open the scan')}</Link>
          </p>
        </div>
        {p.status !== 'completed' && <StatusTag status={p.status} />}
      </div>
      {p.message && <Notice kind="warn">{p.message}</Notice>}
      {p.false_alarms.length > 0 && <Notice kind="warn">{t('False alarms: {0}', p.false_alarms.join('; '))}</Notice>}
      {p.clean && !p.false_alarms.length && (
        <p className="box verdict">
          <Yes ok={p.status === 'completed'} /> {p.status === 'completed' ? t('No false alarm in the clean project') : t('The clean project was not fully checked')}
        </p>
      )}
      {fixed.length ? (
        <>
          <details className="box fold">
            <summary>{t('Old versions: {0} of {1} found', old.filter((c) => c.found).length, old.length)}</summary>
            <Answers list={old} />
          </details>
          <details className="box fold">
            <summary>{t('Fixed versions: {0} of {1} correctly not reported', fixed.filter((c) => !c.found).length, fixed.length)}</summary>
            <Answers list={fixed} />
          </details>
        </>
      ) : (
        old.length > 0 && <Answers list={old} short />
      )}
    </section>
  )
}

function Answers({ list, short }: { list: Tested['checks']; short?: boolean }) {
  // Missed problems come first, so a long list hides nothing that matters.
  const [all, setAll] = useState(!short || list.length < 16)
  const sorted = [...list].sort((a, b) => Number(a.found) - Number(b.found))
  const shown = all ? sorted : sorted.slice(0, 12)
  return (
    <div className="table">
      <table>
        <thead>
          <tr>
            <th>{t('Known problem')}</th>
            <th>{t('Type')}</th>
            <th>{t('Where')}</th>
            <th>{t('Result')}</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((c) => (
            <tr key={c.id}>
              <td>
                <bdi>{c.about}</bdi>
                <small>
                  <bdi>{[c.package, c.advisory].filter(Boolean).join(', ')}</bdi>
                </small>
              </td>
              <td>{categoryName[c.kind]}</td>
              <td>{c.file ? c.line ? t('{0}, line {1}', c.file, c.line) : <bdi>{c.file}</bdi> : c.kind === 'container' ? t('The base image') : t('The dependency files')}</td>
              <td>
                <span className="verdict">
                  <Yes ok={c.found !== Boolean(c.absent)} />
                  {c.note}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {!all && (
        <button className="link more" onClick={() => setAll(true)}>
          {t('Show {0} more', list.length - shown.length)}
        </button>
      )}
    </div>
  )
}
