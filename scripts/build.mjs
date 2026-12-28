// Builds the interface and one program for this computer (or for GOOS/GOARCH).
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const run = (command, cwd, env = {}) => {
  const r = spawnSync(command, { cwd: path.join(root, cwd), shell: true, stdio: 'inherit', env: { ...process.env, ...env } })
  if (r.status !== 0) process.exit(r.status ?? 1)
}
const target = process.env.GOOS ?? { win32: 'windows' }[process.platform] ?? process.platform
run('npm ci', 'frontend')
run('npm run build', 'frontend')
run(`go build -trimpath -ldflags "-s -w" -o ../depscope${target === 'windows' ? '.exe' : ''} ./cmd/depscope`, 'backend', { CGO_ENABLED: '0' })
