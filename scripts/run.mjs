// Runs DEPSCOPE on one computer without Docker.
//
//   node scripts/run.mjs            start the platform and open the browser
//   node scripts/run.mjs evaluate   scan the test projects and print the score
//
// The first run downloads PostgreSQL and the four scanners. They are kept in a
// folder of their own, so nothing is installed on the system.
import { spawn, spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const mode = process.argv[2] ?? 'start'
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const windows = process.platform === 'win32'
const home = process.env.DEPSCOPE_HOME || path.join(windows ? process.env.LOCALAPPDATA || os.homedir() : path.join(os.homedir(), '.local', 'share'), 'DEPSCOPE')
const exe = windows ? '.exe' : ''
const postgres = {
  win32: ['windows-x64', 'gZaGX69jDQLBTVfw0NjgmsJvMVSkdaS24z/jXRgfpQX4oiQ2KGIGsxEpAleCGGYC7ZxWEZcAo7yGHhE0IXGQhg=='],
  linux: ['linux-x64', '99xFwRl+/dokUUBDjUC42CKUrWU+o9iJlbk4U7/S0RJ3fN3I2g3Dmcj1SBgKllrgvFXPRboqMB+SsApm6/W9EQ=='],
}[process.platform]
const postgresVersion = '16.16.0-beta.19'
const app = path.join(root, 'depscope' + exe)
const data = path.join(home, 'database')

// Everything is also written to start.log, so a problem can be read later.
const journal = path.join(root, mode === 'evaluate' ? 'evaluate.log' : 'start.log')
const note = (text) => {
  try {
    fs.appendFileSync(journal, text)
  } catch {
    // The log is only a help. A read-only folder must not stop the start.
  }
}
const say = (text) => {
  console.log('  ' + text)
  note(text + '\n')
}

/** Runs the platform program and shows its output here and in the log. */
function platform(args, env) {
  return new Promise((done) => {
    let child
    try {
      child = spawn(app, args, { env, stdio: ['ignore', 'pipe', 'pipe'] })
    } catch (e) {
      return done({ code: 1, reason: e.message, blocked: e.code === 'UNKNOWN' })
    }
    for (const [from, to] of [[child.stdout, process.stdout], [child.stderr, process.stderr]])
      from.on('data', (b) => {
        to.write(b)
        note(String(b))
      })
    child.once('error', (e) => done({ code: 1, reason: e.message, blocked: e.code === 'UNKNOWN' }))
    child.once('close', (code, signal) => done({ code: code ?? 1, reason: signal ?? `code ${code}` }))
  })
}

class Stop extends Error {}

function settings() {
  const file = path.join(root, '.env')
  if (!fs.existsSync(file)) {
    const example = fs.readFileSync(path.join(root, '.env.example'), 'utf8')
    fs.writeFileSync(file, example.replace(/^DEPSCOPE_TOKEN=.*$/m, 'DEPSCOPE_TOKEN=' + randomBytes(24).toString('hex')), { mode: 0o600 })
    say('Created the settings file .env with a new access token')
  }
  const out = {}
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line)
    if (m && m[2]) out[m[1]] = m[2].replace(/^(["'])(.*)\1$/, '$2')
  }
  if ((out.DEPSCOPE_TOKEN ?? '').length < 16) throw new Stop('DEPSCOPE_TOKEN in the .env file must have at least 16 characters')
  return out
}

async function binaries() {
  const folder = path.join(home, 'postgres-' + postgresVersion)
  const bin = path.join(folder, 'native', 'bin')
  if (fs.existsSync(path.join(folder, 'ready'))) return bin
  say('Downloading PostgreSQL 16 (only the first time) ...')
  const [name, checksum] = postgres
  let file
  try {
    const r = await fetch(`https://registry.npmjs.org/@embedded-postgres/${name}/-/${name}-${postgresVersion}.tgz`)
    if (!r.ok) throw new Error(`the server answered ${r.status}`)
    file = Buffer.from(await r.arrayBuffer())
  } catch (e) {
    throw new Stop(`PostgreSQL could not be downloaded (${e.cause?.message ?? e.message}). Check the internet connection and try again.`)
  }
  if (createHash('sha512').update(file).digest('base64') !== checksum) throw new Stop('The PostgreSQL download does not match its checksum, so it was not used.')
  fs.rmSync(folder, { recursive: true, force: true })
  fs.mkdirSync(folder, { recursive: true })
  const archive = path.join(home, 'postgres.tgz')
  fs.writeFileSync(archive, file)
  check(spawnSync('tar', ['-xzf', archive, '-C', folder, '--strip-components=1'], { encoding: 'utf8' }), 'PostgreSQL could not be unpacked.')
  fs.rmSync(archive)
  // The package stores library links in a list, because npm packages cannot hold links.
  const links = path.join(folder, 'native', 'pg-symlinks.json')
  if (!windows && fs.existsSync(links))
    for (const { source, target } of JSON.parse(fs.readFileSync(links, 'utf8'))) {
      const to = path.join(folder, target)
      if (!fs.existsSync(to)) fs.symlinkSync(path.relative(path.dirname(to), path.join(folder, source)), to)
    }
  if (!windows) for (const f of fs.readdirSync(bin)) fs.chmodSync(path.join(bin, f), 0o755)
  fs.writeFileSync(path.join(folder, 'ready'), '')
  return bin
}

const listening = (port) =>
  new Promise((done) => {
    const s = net.connect({ port, host: '127.0.0.1' })
    s.setTimeout(700)
    s.once('connect', () => (s.destroy(), done(true)))
    for (const e of ['error', 'timeout']) s.once(e, () => (s.destroy(), done(false)))
  })

async function freePort(from) {
  for (let p = from; p < from + 30; p++) if (!(await listening(p))) return p
  throw new Stop(`No free port was found after ${from}`)
}

function check(r, what) {
  if (r.status === 0) return
  // 0xC0000135: a system library is missing.
  if (r.status === 3221225781) throw new Stop('Windows needs the Visual C++ runtime for PostgreSQL. Install it from https://aka.ms/vs/17/release/vc_redist.x64.exe and start again.')
  throw new Stop(`${what}\n${String(r.stderr || r.error?.message || '').trim()}`)
}

async function database() {
  const bin = await binaries()
  const secret = path.join(home, 'database.key')
  if (!fs.existsSync(path.join(data, 'PG_VERSION'))) {
    say('Preparing the database ...')
    fs.rmSync(data, { recursive: true, force: true })
    fs.writeFileSync(secret, randomBytes(24).toString('hex'), { mode: 0o600 })
    const r = spawnSync(path.join(bin, 'initdb' + exe), ['-D', data, '-U', 'depscope', '-A', 'scram-sha-256', '--pwfile', secret, '-E', 'UTF8', '--locale=C'], { encoding: 'utf8', windowsHide: true })
    if (r.status !== 0) fs.rmSync(data, { recursive: true, force: true })
    check(r, 'The database could not be prepared.')
  }
  const ctl = path.join(bin, 'pg_ctl' + exe)
  const url = (port) => `postgres://depscope:${fs.readFileSync(secret, 'utf8').trim()}@127.0.0.1:${port}/postgres?sslmode=disable`
  if (spawnSync(ctl, ['status', '-D', data], { stdio: 'ignore', windowsHide: true }).status === 0) {
    const port = Number(fs.readFileSync(path.join(data, 'postmaster.pid'), 'utf8').split(/\r?\n/)[3])
    return { url: url(port), stop() {} }
  }
  const port = await freePort(54329)
  const log = path.join(home, 'database.log')
  const unix = windows ? '' : ` -c unix_socket_directories=''`
  // Output stays closed: the database would keep an open pipe and this call would never return.
  const r = spawnSync(ctl, ['start', '-w', '-t', '60', '-D', data, '-l', log, '-o', `-p ${port} -c listen_addresses=127.0.0.1${unix}`], { stdio: 'ignore', windowsHide: true })
  if (r.status !== 0) check(r, `The database did not start. Details are in ${log}`)
  return { url: url(port), stop: () => void spawnSync(ctl, ['stop', '-m', 'fast', '-w', '-D', data], { stdio: 'ignore', windowsHide: true }) }
}

function answers(address, token) {
  return new Promise((done) => {
    const r = http.get(address + '/api/status', { agent: false, timeout: 3000, headers: { Authorization: 'Bearer ' + token } }, (res) => {
      let body = ''
      res.setEncoding('utf8')
      res.on('data', (d) => (body += d))
      res.on('end', () => done(res.statusCode === 200 && body.includes('"scanners"')))
      res.on('error', () => done(false))
    })
    r.on('timeout', () => r.destroy())
    r.on('error', () => done(false))
  })
}

function open(address) {
  const system = '/mnt/c/Windows/System32/rundll32.exe'
  if (!process.env.DEPSCOPE_NO_BROWSER && (windows || fs.existsSync(system)))
    return spawn(windows ? 'rundll32' : system, ['url.dll,FileProtocolHandler', address], { stdio: 'ignore', detached: true }).on('error', () => undefined).unref()
  // The address holds the access token, so it is shown but not written to the log.
  console.log(`\n  Open this address in your browser:\n  ${address}\n`)
}

/** Smart App Control refuses unsigned programs. Linux inside Windows runs the same platform. */
function linux() {
  const list = spawnSync('wsl.exe', ['--list', '--quiet'], { env: { ...process.env, WSL_UTF8: '1' }, encoding: 'utf8', windowsHide: true })
  const names = (list.status === 0 ? list.stdout : '').replaceAll('\0', '').split(/\r?\n/).map((n) => n.trim())
  const name = names.find((n) => n && !n.startsWith('docker-'))
  if (!name)
    throw new Stop(`Windows Smart App Control does not allow unsigned programs, so DEPSCOPE has to run in Linux inside Windows.

  1. Right-click the Start button and open Terminal (Admin)
  2. Run this command:  wsl --install -d Ubuntu
  3. Restart the computer, then open start.bat again`)
  say(`Windows does not allow unsigned programs, so DEPSCOPE runs in Linux (${name}).`)
  process.exitCode = spawnSync('wsl.exe', ['-d', name, '--', 'bash', './start.sh', mode], { cwd: root, stdio: 'inherit' }).status ?? 1
}

async function main() {
  console.log('\n  DEPSCOPE\n')
  if (process.arch !== 'x64') throw new Stop('This package needs a 64-bit Intel or AMD computer. On other computers use Docker.')
  if (!fs.existsSync(app)) throw new Stop(`${path.basename(app)} is missing. Build it with: node scripts/build.mjs`)
  const env = settings()
  const wanted = Number(process.env.DEPSCOPE_PORT || env.DEPSCOPE_PORT || 8080)
  const remembered = path.join(home, 'port')
  fs.mkdirSync(home, { recursive: true })
  const before = fs.existsSync(remembered) ? Number(fs.readFileSync(remembered, 'utf8')) : wanted
  const link = (port) => `http://localhost:${port}/#token=${env.DEPSCOPE_TOKEN}`
  if (mode === 'start' && (await answers(`http://127.0.0.1:${before}`, env.DEPSCOPE_TOKEN))) {
    say('DEPSCOPE is already running. Opening the browser.')
    return open(link(before))
  }

  const run = { ...process.env, ...env, DEPSCOPE_PORT: '', DEPSCOPE_TOOLS_DIR: path.join(home, 'tools'), DEPSCOPE_DATA_DIR: path.join(home, 'data') }
  say('Preparing the four scanners ...')
  const prepared = await platform(['tools'], run)
  if (prepared.blocked && windows) return linux()
  if (prepared.code !== 0) throw new Stop(`A scanner could not be prepared (${prepared.reason}). Check the internet connection, or whether Windows Security blocked ${path.basename(app)}, and try again.`)
  const db = await database()
  run.DATABASE_URL = db.url
  try {
    if (mode === 'evaluate') {
      process.exitCode = (await platform(['evaluate'], run)).code
      return
    }
    const port = await freePort(wanted)
    run.DEPSCOPE_ADDR = `127.0.0.1:${port}`
    run.DEPSCOPE_PUBLIC_URL ||= `http://localhost:${port}`
    fs.writeFileSync(remembered, String(port))
    const log = path.join(home, 'depscope.log')
    const out = fs.openSync(log, 'w')
    const server = spawn(app, ['serve'], { env: run, stdio: ['ignore', out, out], windowsHide: true })
    const ended = new Promise((done) => server.once('exit', done))
    const stop = () => server.kill()
    for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK']) process.on(s, stop)
    let up = false
    for (let i = 0; i < 80 && server.exitCode === null && !up; i++) {
      up = await answers(`http://127.0.0.1:${port}`, env.DEPSCOPE_TOKEN)
      if (!up) await new Promise((r) => setTimeout(r, 500))
    }
    if (!up) {
      stop()
      throw new Stop(`DEPSCOPE did not start. The last lines of the log:\n${fs.readFileSync(log, 'utf8').split('\n').slice(-8).join('\n')}`)
    }
    say(`DEPSCOPE is running at http://localhost:${port}`)
    say('Keep this window open. Press Ctrl+C here to stop.')
    open(link(port))
    await ended
    say('DEPSCOPE stopped.')
  } finally {
    db.stop()
  }
}

let finished = false
process.on('exit', (code) => {
  if (!finished) process.exitCode = code || 1
  note(`exit ${process.exitCode ?? code}\n`)
})
try {
  fs.writeFileSync(journal, `${new Date().toISOString()} ${mode}, Node ${process.version}, ${process.platform} ${os.release()}\n`)
} catch {
  // See note().
}
main()
  .catch((e) => {
    const text = e instanceof Stop ? e.message : (e.stack ?? String(e))
    console.error('\n  ' + text)
    note(text + '\n')
    process.exitCode = 1
  })
  .finally(() => (finished = true))
