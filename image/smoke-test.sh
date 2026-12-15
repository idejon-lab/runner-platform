#!/usr/bin/env bash
# Runs inside the built image, under the same user and restrictions as a runner pod.
set -euxo pipefail
test "$(id -u)" = 1001
test -x /home/runner/run.sh
# The image also logs to stdout, so look for the line that is exactly the version.
/home/runner/bin/Runner.Listener --version | grep -Fx "$1" >/dev/null
terraform version -json | jq -e --arg want "$2" '.terraform_version == $want'
for tool in git python3 curl jq unzip bash tar; do command -v "$tool" >/dev/null; done
# The *_alpine builds are only for Alpine job containers and cannot run here.
for node in /home/runner/externals/node*/bin/node; do
  case "$node" in *_alpine/*) continue ;; esac
  "$node" --version
done
if sudo -n true 2>/dev/null; then echo "runner user must not have sudo" >&2; exit 1; fi
echo "smoke test passed"
