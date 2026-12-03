#!/usr/bin/env bash
# BLAST RADIUS: resource
# TICKET: idejon-lab-development-bootstrap
# Reviewed host content: execute only through the bootstrap/remediation pipeline.
set -euo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
exec /usr/bin/python3 /opt/idejon-lab/src/enrollment.py "${1:-/etc/idejon-lab/enrollment.json}" --install-zero
