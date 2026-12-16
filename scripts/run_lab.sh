#!/usr/bin/env sh
set -eu
lab_name="${1:?usage: scripts/run_lab.sh <bola|sqli|ssrf>}"
case "$lab_name" in bola|sqli|ssrf) ;; *) echo "Unknown lab: $lab_name" >&2; exit 2;; esac
runner="vulnerabilities/${lab_name}/run.sh"
if [ ! -x "$runner" ]; then echo "$lab_name lab is not implemented yet. Expected executable: $runner" >&2; exit 3; fi
exec "$runner"
