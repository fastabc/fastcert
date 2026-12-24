#!/bin/sh
# Source release manifests are distinct from checkout-backed CLI packaging.
set -eu
cd "$(dirname "$0")/.."
GO="${GO:-go}"
export GOWORK=off GO
python3 scripts/check-module-manifests.py release https
