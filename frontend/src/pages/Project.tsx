import { useState, type FormEvent } from 'react'
import { patch, post, remove, useApi } from '../api'
import { go, Link } from '../router'
import { isLive, origin, took, when } from '../text'
import type { Project, Scan } from '../types'
import { Loading, Notice, StatusTag } from '../ui'
import { t } from '../lang'

export function ProjectPage({ id }: { id: string }) {
  const project = useApi<Project>(`/projects/${id}`)
  const scans = useApi<{ scans: Scan[] }>(`/projects/${id}/scans`, (d) => (d.scans.some(isLive) ? 2000 : false))
  const [message, setMessage] = useState<{ kind: 'info' | 'error'; text: string } | null>(null)
  const [asking, setAsking] = useState(false)
  const p = project.data
  if (project.error) return <Notice kind="error">{project.error}</Notice>
  if (!p) return <Loading what={t('the project')} />

  const fail = (e: unknown) => setMessage({ kind: 'error', text: (e as Error).message })
  const start = async (file?: File) => {
    try {
      const body = file && new FormData()
      if (file && body) body.set('file', file)
      const { scan } = await post<{ scan: Scan }>(`/projects/${id}/scans`, body)
      go('/scans/' + scan.id)
    } catch (e) {
      fail(e)
    }
  }
  const save = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const f = new FormData(e.currentTarget)
    try {
      await patch(`/projects/${id}`, { name: f.get('name'), default_branch: f.get('branch') ?? undefined, image_reference: f.get('image') })
      project.reload()
      setMessage({ kind: 'info', text: t('Saved. The next scan uses these settings.') })
    } catch (x) {
      fail(x)
    }
  }
  const erase = async () => {
    try {
      await remove(`/projects/${id}`)
      go('/projects')
    } catch (e) {
      setAsking(false)
      fail(e)
    }
  }
  const upload = p.source === 'zip' && !p.sample
  return (
    <div className="narrow">
      <div className="head">
        <div>
          <h1>{p.name}</h1>
          <p>{p.sample ? t('Test project that comes with DEPSCOPE') : p.source === 'zip' ? t('Uploaded as a ZIP file') : <a href={p.repository_url} target="_blank" rel="noreferrer">{p.repository_url.replace('https://', '')}</a>}</p>
        </div>
        {upload ? (
          <label className="btn">
            {t('Upload a new version')}
            <input className="hide" type="file" accept=".zip,application/zip" onChange={(e) => e.target.files?.[0] && start(e.target.files[0])} />
          </label>
        ) : (
          <button className="btn" onClick={() => start()}>
            {t('Scan again')}
          </button>
        )}
      </div>
      {message && <Notice kind={message.kind}>{message.text}</Notice>}
      <h2>{t('Scans')}</h2>
      {scans.error && <Notice kind="error">{scans.error}</Notice>}
      {!scans.data && !scans.error && <Loading what={t('the scans')} />}
      {scans.data?.scans.length === 0 && <p className="lead">{t('No scan yet.')}</p>}
      {!!scans.data?.scans.length && (
        <ul className="plist short">
          {scans.data.scans.map((s) => (
            <li key={s.id}>
              <Link href={'/scans/' + s.id}>
                <span className="who">
                  <b>{origin(s)}</b>
                  <span>{s.commit_sha ? t('Commit {0}', s.commit_sha.slice(0, 7)) : took(s) && t('Took {0}', took(s))}</span>
                </span>
                <span className="last">{when(s.created_at)}</span>
                <span className="mark">
                  <StatusTag status={s.status} />
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
      {!p.sample && (
        <>
          <h2>{t('Settings')}</h2>
          <form className="box form" onSubmit={save} key={p.name + p.default_branch + p.image_reference}>
            <div>
              <label htmlFor="name">{t('Name')}</label>
              <input id="name" name="name" defaultValue={p.name} required />
            </div>
            {p.source === 'github' && (
              <div>
                <label htmlFor="branch">
                  {t('Branch')}{' '} <span>{t('optional')}</span>
                </label>
                <input id="branch" name="branch" defaultValue={p.default_branch} placeholder={t('The main branch')} spellCheck={false} />
              </div>
            )}
            <div>
              <label htmlFor="image">
                {t('Container image')}{' '} <span>{t('optional')}</span>
              </label>
              <input id="image" name="image" defaultValue={p.image_reference} placeholder="nginx:1.27" spellCheck={false} />
            </div>
            <button className="btn">{t('Save')}</button>
          </form>
        </>
      )}
      <h2>{t('Delete the project')}</h2>
      <p className="lead">{t('This removes the project, its scans and its reports from this server. It does not touch the original project.')}</p>
      {asking ? (
        <div className="row">
          <button className="btn danger" onClick={erase}>
            {t('Delete {0}', p.name)}
          </button>
          <button className="line" onClick={() => setAsking(false)}>
            {t('Keep it')}
          </button>
        </div>
      ) : (
        <button className="line" onClick={() => setAsking(true)}>
          {t('Delete this project')}
        </button>
      )}
    </div>
  )
}
