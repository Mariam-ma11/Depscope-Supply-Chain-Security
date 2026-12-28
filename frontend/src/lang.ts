// The interface in two languages. Every text is written in English in the
// pages and looked up here. The server translates its own texts: it reads the
// language from the X-Language header.
import { ar } from './ar'

export type Lang = 'en' | 'ar'
const KEY = 'depscope-language'

function read(): Lang {
  try {
    const saved = localStorage.getItem(KEY)
    if (saved === 'ar' || saved === 'en') return saved
  } catch {
    // Private windows can refuse storage. The browser's language decides then.
  }
  return navigator.language.toLowerCase().startsWith('ar') ? 'ar' : 'en'
}

export const lang = read()
export const rtl = lang === 'ar'

/** Keeps the choice and opens the same page in the other language. */
export function setLang(next: Lang) {
  try {
    localStorage.setItem(KEY, next)
  } catch {
    return
  }
  location.reload()
}

/** Keeps an English name in one piece inside an Arabic sentence. */
const keep = (s: string) => `\u2068${s}\u2069`

/** English has two forms. Arabic has four: one, two, three to ten, and more. */
function plural(n: number, forms: string[]): string {
  if (!rtl) return `${n.toLocaleString('en')} ${n === 1 ? forms[0] : forms[1]}`
  const [one, two, few, many] = forms
  if (n === 1) return one!
  if (n === 2) return two!
  return `${n.toLocaleString('en')} ${n % 100 >= 3 && n % 100 <= 10 ? few : many}`
}

/** Returns a text in the chosen language, with {0}, {1}… filled in. {0:part|parts} is a number with its noun. */
export function t(text: string, ...values: (string | number)[]): string {
  const s = rtl ? (ar[text] ?? text) : text
  return s.replace(/\{(\d)(?::([^}]*))?\}/g, (_, i: string, forms?: string) => {
    const v = values[Number(i)] ?? ''
    if (typeof v === 'number') return forms ? plural(v, forms.split('|')) : v.toLocaleString('en')
    return rtl && /[A-Za-z]/.test(v) ? keep(v) : v
  })
}
