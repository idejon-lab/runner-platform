#!/usr/bin/env bash
# Build the runner image and smoke test it. Usage: image/build.sh <local-tag>
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
tag="${1:?local image tag required}"
# Expected versions come from the Dockerfile so there is one place to bump them.
runner="$(sed -n 's|^FROM ghcr.io/actions/actions-runner:\([0-9.]*\)@.*|\1|p' "$dir/Dockerfile")"
terraform="$(sed -n 's|^ARG TERRAFORM_VERSION=||p' "$dir/Dockerfile")"
test -n "$runner" && test -n "$terraform"
docker build --platform linux/amd64 --pull --tag "$tag" "$dir"
docker run --rm --user 1001:1001 --cap-drop ALL --security-opt no-new-privileges \
  --volume "$dir/smoke-test.sh:/tmp/smoke-test.sh:ro" \
  "$tag" bash /tmp/smoke-test.sh "$runner" "$terraform"
