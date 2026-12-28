import { useEffect, useState, useSyncExternalStore, type ReactNode } from 'react'
import { getToken, onToken, setToken } from './api'
import mark from './assets/mark.png'
import word from './assets/word.png'
import { Accuracy } from './pages/Accuracy'
import { Home } from './pages/Home'
import { NewScan } from './pages/NewScan'
import { ProjectPage } from './pages/Project'
import { ProjectsPage } from './pages/Projects'
import { ScanPage } from './pages/Scan'
import { Setup } from './pages/Setup'
import { SignIn } from './pages/SignIn'
import { Link, useLocation } from './router'
import { lang, setLang, t } from './lang'

export function App() {
  const token = useSyncExternalStore(onToken, getToken)
  const { pathname } = useLocation()
  const [, page = '', id = ''] = pathname.split('/')
  const home = page === ''

  let title = 'DEPSCOPE'
  let body: ReactNode
  if (home) body = <Home signedIn={token !== ''} />
  else if (!token) body = <SignIn />
  else if (page === 'new') [title, body] = [t('Scan a project'), <NewScan />]
  else if (page === 'projects' && !id) [title, body] = [t('Projects'), <ProjectsPage />]
  else if (page === 'projects' && id) [title, body] = [t('Project'), <ProjectPage key={id} id={id} />]
  else if (page === 'scans' && id) [title, body] = [t('Scan'), <ScanPage key={id} id={id} />]
  else if (page === 'accuracy') [title, body] = [t('Accuracy'), <Accuracy />]
  else if (page === 'setup') [title, body] = [t('Setup'), <Setup />]
  else body = <NotFound />

  useEffect(() => {
    document.title = title === 'DEPSCOPE' ? title : `${title} | DEPSCOPE`
  }, [title])

  return (
    <>
      <a className="skip" href="#main">
        {t('Skip to the content')}
      </a>
      <Header home={home} page={page} signedIn={token !== ''} />
      <main id="main" className={home ? '' : 'page'} tabIndex={-1}>
        {body}
      </main>
    </>
  )
}

function Header({ home, page, signedIn }: { home: boolean; page: string; signedIn: boolean }) {
  const item = (href: string, name: string, on: boolean) => (
    <Link href={href} aria-current={on ? 'page' : undefined}>
      {name}
    </Link>
  )
  const [moved, setMoved] = useState(false)
  useEffect(() => {
    const look = () => setMoved(scrollY > 40)
    look()
    addEventListener('scroll', look, { passive: true })
    return () => removeEventListener('scroll', look)
  }, [])
  return (
    <header className={home && !moved ? 'bar-top' : 'bar-top solid'}>
      <Link className="logo" href="/" aria-label={t('DEPSCOPE home')}>
        <img src={mark} alt="" />
        <img className="word" src={word} alt="" />
      </Link>
      <nav aria-label={t('Main')}>
        {item('/projects', t('Projects'), page === 'projects' || page === 'scans')}
        {item('/accuracy', t('Accuracy'), page === 'accuracy')}
        {item('/setup', t('Setup'), page === 'setup')}
        {signedIn && (
          <button className="plain" onClick={() => setToken('')}>
            {t('Sign out')}
          </button>
        )}
        <button className="lang" lang={lang === 'ar' ? 'en' : 'ar'} onClick={() => setLang(lang === 'ar' ? 'en' : 'ar')}>
          {lang === 'ar' ? 'English' : 'العربية'}
        </button>
        {!home && (
          <Link className="btn small" href="/">
            {t('New scan')}
          </Link>
        )}
      </nav>
    </header>
  )
}

function NotFound() {
  return (
    <section className="empty">
      <h1>{t('This page does not exist')}</h1>
      <Link className="btn" href="/">
        {t('Go to the first page')}
      </Link>
    </section>
  )
}
