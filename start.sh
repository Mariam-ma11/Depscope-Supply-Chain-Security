#!/usr/bin/env bash
# Starts DEPSCOPE on Linux (a server, or Linux inside Windows).
#
#   bash start.sh            start the platform
#   bash start.sh evaluate   scan the test projects and print the score
set -euo pipefail
mode="${1:-start}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
user=depscope

if [ "$(uname -m)" != x86_64 ]; then
  echo "This package needs a 64-bit Intel or AMD computer. On other computers use Docker." >&2
  exit 1
fi

missing=()
for tool in git curl tar; do command -v "$tool" >/dev/null || missing+=("$tool"); done
if [ ${#missing[@]} -gt 0 ]; then
  if [ "$(id -u)" = 0 ] && command -v apt-get >/dev/null; then
    echo "  Installing ${missing[*]} ..."
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}" ca-certificates >/dev/null
  else
    echo "Install these programs first: ${missing[*]}" >&2
    exit 1
  fi
fi

# PostgreSQL refuses to run as root, and DEPSCOPE does not need it either.
if [ "$(id -u)" = 0 ]; then
  id "$user" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$user"
  target=/opt/depscope
  # A new start replaces an older one that is still running.
  if [ "$mode" = start ] && pkill -INT -u "$user" -f 'scripts/run.mjs start'; then
    echo "  Stopping the earlier DEPSCOPE ..."
    for _ in $(seq 30); do pgrep -u "$user" -f 'scripts/run.mjs start' >/dev/null || break; sleep 1; done
  fi
  if [ "$mode" = start ] && command -v flock >/dev/null; then
    exec 9>/var/lock/depscope.lock
    flock -w 5 9 || { echo "Another start of DEPSCOPE is still working. Wait a minute and try again." >&2; exit 1; }
  fi
  if [ "$here" != "$target" ]; then
    mkdir -p "$target/scripts"
    cp -f "$here/depscope" "$here/start.sh" "$here/.env.example" "$target/"
    cp -f "$here"/scripts/*.mjs "$target/scripts/"
    if [ -f "$here/.env" ] && [ ! -f "$target/.env" ]; then cp "$here/.env" "$target/.env"; fi
  fi
  chown -R "$user:" "$target"
  chmod 755 "$target/depscope"
  runuser -u "$user" -- env HOME="$(getent passwd "$user" | cut -d: -f6)" bash "$target/start.sh" "$mode" </dev/null &
  child=$!
  # The user switch starts a session of its own, so closing the window has to be passed on.
  trap 'pkill -INT -u "$user" -f "scripts/run.mjs $mode" || true' HUP INT TERM
  status=0
  while kill -0 "$child" 2>/dev/null; do wait "$child" && status=0 || status=$?; done
  exit "$status"
fi

home="${DEPSCOPE_HOME:-$HOME/.local/share/DEPSCOPE}"
node="$(command -v node || true)"
if [ -z "$node" ] || [ "$("$node" -p 'Number(process.versions.node.split(".")[0]) >= 20')" != true ]; then
  node="$home/node/bin/node"
  if [ ! -x "$node" ]; then
    echo "  Downloading Node.js (only the first time) ..."
    mkdir -p "$home/node"
    file="$(mktemp "$home/node.XXXXXX")"
    curl -fsSL --retry 3 -o "$file" https://registry.npmjs.org/node-linux-x64/-/node-linux-x64-22.24.0.tgz
    echo "bd960f941dc8bede095da8f8fc9c90cb714e80bf01ac4c04a0d3218c3039360cdf92eba862adda948e358ea7403233976d3a7551ce262ed914e1824579590a23  $file" | sha512sum --check --status || {
      rm -f "$file"
      echo "The Node.js download does not match its checksum, so it was not used." >&2
      exit 1
    }
    tar -xzf "$file" -C "$home/node" --strip-components=1 package/bin/node
    rm -f "$file"
  fi
fi
cd "$here"
exec "$node" scripts/run.mjs "$mode"
