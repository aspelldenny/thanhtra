#!/usr/bin/env bash
# validate-vibe.sh - regression gate for the wave-1 deterministic checks.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

python3 scripts/validate-vibe.py
