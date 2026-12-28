import { useState, type FormEvent } from 'react'
import { tryToken } from '../api'
import { Notice } from '../ui'
import { t } from '../lang'

export function SignIn() {
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const value = String(new FormData(e.currentTarget).get('token')).trim()
    if (!value) return setError(t('Enter the access token'))
    setBusy(true)
    try {
      await tryToken(value)
    } catch (x) {
      setError((x as Error).message)
      setBusy(false)
    }
  }
  return (
    <section className="signin">
      <h2>{t('Enter the access token')}</h2>
      <p>{t('The start window opens this page with the token already filled in. You can also find it in the .env file on the server.')}</p>
      {error && <Notice kind="error">{error}</Notice>}
      <form onSubmit={submit}>
        <label htmlFor="token">{t('Access token')}</label>
        <input id="token" name="token" type="password" autoComplete="current-password" spellCheck={false} />
        <button className="btn" disabled={busy}>
          {busy ? t('Checking…') : t('Open DEPSCOPE')}
        </button>
      </form>
    </section>
  )
}
