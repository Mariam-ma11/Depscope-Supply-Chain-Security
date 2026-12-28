// Runs DEPSCOPE on your own Linux server and opens it here through SSH.
//
// The platform listens only inside the server, so nobody on the internet can
// open it. The server address is in server.json, and the key stays here.
import { spawn, spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const mode = process.argv[2] ?? 'start'
const journal = path.join(root, 'server.log')
const port = 18765
fs.writeFileSync(journal, `${new Date().toISOString()} ${mode}\n`)
const show = (text) => {
  process.stdout.write(text)
  // The access token never goes into the log.
  fs.appendFileSync(journal, text.replace(/#token=\S+/g, '#token=hidden'))
}
const stop = (text) => {
  show(`\n  ${text}\n`)
  process.exitCode = 1
}

function main() {
  const file = path.join(root, 'server.json')
  if (!fs.existsSync(file)) return stop('server.json is missing. Write it like this: {"host": "root@203.0.113.10", "key": "~/.ssh/id_ed25519"}')
  const { host, key } = JSON.parse(fs.readFileSync(file, 'utf8'))
  if (!/^[a-z_][a-z0-9_-]*@[A-Za-z0-9.:-]+$/.test(host)) return stop('The host in server.json is not valid')
  const identity = key.replace(/^~/, os.homedir())
  if (!fs.existsSync(identity)) return stop(`The key ${key} was not found on this computer`)
  const options = ['-i', identity, '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=15', '-o', 'ServerAliveInterval=30']
  const run = (command, args) => {
    const r = spawnSync(command, args, { cwd: root, encoding: 'utf8' })
    if (r.status !== 0) show((r.stderr || r.error?.message || '') + '\n')
    return r.status === 0
  }
  const upload = '/root/depscope-upload'
  show(`\n  DEPSCOPE on ${host}\n\n  Sending the program ...\n`)
  if (!run('ssh', [...options, host, `mkdir -p ${upload}/scripts`])) return stop('The server did not accept the connection. Check that it is on and that the key still works.')
  if (!run('scp', ['-q', ...options, 'depscope', 'start.sh', '.env.example', `${host}:${upload}/`]) || !run('scp', ['-q', ...options, 'scripts/run.mjs', `${host}:${upload}/scripts/`])) return stop('The program could not be sent')

  const tunnel = mode === 'start' ? ['-L', `127.0.0.1:${port}:127.0.0.1:${port}`, '-o', 'ExitOnForwardFailure=yes'] : []
  // A terminal on the server side makes the platform stop when this window closes.
  const child = spawn('ssh', ['-tt', ...options, ...tunnel, host, `DEPSCOPE_PORT=${port} DEPSCOPE_NO_BROWSER=1 bash ${upload}/start.sh ${mode}`], { stdio: ['ignore', 'pipe', 'pipe'] })
  let opened = false
  let seen = ''
  const read = (b) => {
    const text = String(b).replaceAll('\r', '')
    show(text)
    seen = (seen + text).slice(-4000)
    const link = /http:\/\/localhost:\d+\/#token=[a-f0-9]{16,}/.exec(seen)?.[0]
    if (link && !opened && process.platform === 'win32') {
      opened = true
      spawn('rundll32', ['url.dll,FileProtocolHandler', link], { stdio: 'ignore', detached: true }).on('error', () => undefined).unref()
    }
  }
  child.stdout.on('data', read)
  child.stderr.on('data', read)
  child.on('error', (e) => stop(e.message))
  child.on('close', (code) => {
    show(`\n  The connection ended (${code}).\n`)
    process.exitCode = code ? 1 : 0
  })
  for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK']) process.on(s, () => child.kill())
}
main()
