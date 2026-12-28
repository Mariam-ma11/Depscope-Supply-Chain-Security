import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { loadToken } from './api'
import { App } from './App'
import { lang, rtl } from './lang'
import './styles.css'

document.documentElement.lang = lang
document.documentElement.dir = rtl ? 'rtl' : 'ltr'
loadToken()
createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
