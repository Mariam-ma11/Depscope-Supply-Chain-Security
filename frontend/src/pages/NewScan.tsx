import { useState, type DragEvent, type FormEvent } from 'react'
import { startScan, useApi } from '../api'
import { go, useLocation } from '../router'
import type { ServerStatus } from '../types'
import { Notice } from '../ui'
import { SampleButton } from './Projects'
import { t } from '../lang'

export function NewScan() {
  const repo = useLocation().searchParams.get('repo') ?? ''
  const [source, setSource] = useState<'github' | 'zip'>('github')
  const [file, setFile] = useState<File | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const status = useApi<ServerStatus>('/status').data
  const limit = status?.limits.upload_mb ?? 50

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = new FormData(e.currentTarget)
    const text = (k: string) => String(form.get(k) ?? '').trim()
    setError('')
    if (source === 'github' && !text('repo')) return setError(t('Enter the address of the repository'))
    if (source === 'zip' && !file) return setError(t('Choose a ZIP file'))
    if (file && source === 'zip' && file.size > limit * 1024 * 1024) return setError(t('The ZIP is larger than {0} MB. Leave out folders like node_modules.', limit))
    if (!form.get('authorized')) return setError(t('Confirm that you own this project or have permission to scan it'))
    setBusy(true)
    try {
      go('/scans/' + (await startScan({ repo: text('repo'), file: source === 'zip' ? file : null, branch: text('branch'), image: text('image'), name: text('name') })))
    } catch (x) {
      setError((x as Error).message)
      setBusy(false)
    }
  }
  const choose = (s: 'github' | 'zip') => {
    setSource(s)
    setError('')
  }
  const drop = (e: DragEvent) => {
    e.preventDefault()
    const f = e.dataTransfer.files[0]
    if (f) setFile(f)
  }

  return (
    <div className="narrow">
      <h1>{t('Scan a project')}</h1>
      <p className="lead">{t('DEPSCOPE reads the files and deletes its copy after the scan. It never runs the project’s code.')}</p>
      <form className="box form" onSubmit={submit} noValidate>
        <fieldset className="choose">
          <legend>{t('Where is the project?')}</legend>
          <label>
            <input type="radio" name="source" checked={source === 'github'} onChange={() => choose('github')} />
            {t('On GitHub')}
          </label>
          <label>
            <input type="radio" name="source" checked={source === 'zip'} onChange={() => choose('zip')} />
            {t('In a ZIP file')}
          </label>
        </fieldset>
        {source === 'github' ? (
          <div className="pair">
            <div>
              <label htmlFor="repo">{t('Repository')}</label>
              <input id="repo" name="repo" defaultValue={repo} placeholder="github.com/your-team/project" spellCheck={false} autoComplete="off" />
            </div>
            <div>
              <label htmlFor="branch">
                {t('Branch')}{' '} <span>{t('optional')}</span>
              </label>
              <input id="branch" name="branch" placeholder="main" spellCheck={false} />
            </div>
          </div>
        ) : (
          <>
            <label className="drop" onDragOver={(e) => e.preventDefault()} onDrop={drop}>
              <input type="file" accept=".zip,application/zip" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
              <b>{file ? file.name : t('Choose a ZIP file, or drop it here')}</b>
              <span>{file ? t('{0} MB. Click to choose another file.', (file.size / 1024 / 1024).toFixed(1)) : t('Up to {0} MB. Leave out folders like node_modules.', limit)}</span>
            </label>
            <div>
              <label htmlFor="name">
                {t('Project name')}{' '} <span>{t('optional')}</span>
              </label>
              <input id="name" name="name" placeholder={t('The name of the file')} />
            </div>
          </>
        )}
        <div>
          <label htmlFor="image">
            {t('Container image')}{' '} <span>{t('optional')}</span>
          </label>
          <input id="image" name="image" placeholder="nginx:1.27" spellCheck={false} aria-describedby="image-help" />
          <p id="image-help" className="help">
            {t('Add the image the project runs on, and Trivy will check it too. The image must be public.')}
          </p>
        </div>
        <label className="tick">
          <input type="checkbox" name="authorized" />
          <span>{t('I own this project, or I have permission to scan it.')}</span>
        </label>
        {error && <Notice kind="error">{error}</Notice>}
        <button className="btn" disabled={busy}>
          {busy ? t('Starting…') : t('Start the scan')}
        </button>
      </form>
      <div className="samples">
        <h2>{t('No project at hand?')}</h2>
        <p>{t('Two test projects come with DEPSCOPE: an online store that nobody updated since 2021, and a clean project.')}</p>
        <div className="row">
          <SampleButton className="btn quiet" name="storefront-api" label={t('Scan the one with problems')} />
          <SampleButton className="btn quiet" name="notes-service" label={t('Scan the clean one')} />
        </div>
      </div>
    </div>
  )
}
