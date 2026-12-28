import { useApi } from '../api'
import { checkName, scannerName } from '../text'
import type { ServerStatus } from '../types'
import { Copy, Loading, Notice, Yes } from '../ui'
import { t } from '../lang'

export function Setup() {
  const { data, error } = useApi<ServerStatus>('/status')
  if (error) return <Notice kind="error">{error}</Notice>
  if (!data) return <Loading what={t('the setup')} />
  const { webhook, reports_status: reports, webhook_url: url } = data.github
  const local = /\/\/(localhost|127\.)/.test(url)
  return (
    <div className="narrow">
      <h1>{t('Setup')}</h1>
      <h2>{t('Scanners')}</h2>
      <p className="lead">{t('Before every scan, DEPSCOPE compares each scanner file with its known fingerprint. A changed file is never used.')}</p>
      <div className="table">
        <table>
          <thead>
            <tr>
              <th>{t('Scanner')}</th>
              <th>{t('Version')}</th>
              <th>{t('Checks')}</th>
              <th>{t('File')}</th>
            </tr>
          </thead>
          <tbody>
            {data.scanners.map((s) => (
              <tr key={s.name}>
                <td>{scannerName[s.name]}</td>
                <td>{s.version}</td>
                <td>{checkName[s.name]}</td>
                <td>
                  <span className="verdict">
                    <Yes ok={s.verified} /> {s.verified ? t('Verified') : t('Missing or changed. Run start.bat again.')}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <h2>{t('Check pull requests on GitHub')}</h2>
      <p className="lead">{t('This is optional. Scanning works without it.')}</p>
      <p className="verdict">
        <Yes ok={webhook} /> {webhook ? t('This server accepts signed GitHub events') : t('Not connected yet')}
      </p>
      <p className="verdict">
        <Yes ok={reports} /> {reports ? t('Results are sent back to the pull request') : t('Results are not sent to GitHub, because no GitHub token is set')}
      </p>
      <ol className="steps box">
        <li>
          <b>{t('Scan the repository once with “Scan a project”')}</b>
          <p>{t('Events are accepted only from projects that were added here.')}</p>
        </li>
        <li>
          <b>{t('Add two values to the .env file, then start DEPSCOPE again')}</b>
          <pre>{'GITHUB_WEBHOOK_SECRET=a long random text\nGITHUB_TOKEN=a token that can write commit statuses'}</pre>
          <p>{t('Create the token on GitHub under Settings, Developer settings, Fine-grained tokens. Choose the one repository, with “Commit statuses: read and write” and “Contents: read”.')}</p>
        </li>
        <li>
          <b>{t('In the repository on GitHub, open Settings, Webhooks, Add webhook')}</b>
          <p>{t('Use this address, the content type application/json, and the same secret. Choose the events “Pushes” and “Pull requests”.')}</p>
          <pre>{url}</pre>
          <Copy text={url} />
          {local && <Notice kind="warn">{t('GitHub cannot reach this address, because it exists only on this computer. Put DEPSCOPE on a public server, or use a tunnel, and set DEPSCOPE_PUBLIC_URL to the public address.')}</Notice>}
        </li>
      </ol>
      <h2>{t('Limits')}</h2>
      <p>
        {t('A ZIP file can be up to {0} MB, and up to {1} MB and {2} files after it is unpacked.', data.limits.upload_mb, data.limits.extracted_mb, data.limits.files)}
      </p>
      <p className="help">{t('DEPSCOPE does not look for viruses inside files, and it does not test the software while it runs. It reads the lists of parts, the text of the files and the container image.')}</p>
    </div>
  )
}
