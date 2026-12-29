#!/usr/bin/env bash
cd "$(dirname "$0")" || exit 1
bash verify-phase4-live.sh
result=$?
printf '\nExit status: %s\n' "$result"
read -r -p 'Press Enter to close... ' _
exit "$result"
