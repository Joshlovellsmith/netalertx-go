#!/usr/bin/env bash
set -euo pipefail

MODE="${1:---all}"
REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

FORBIDDEN_REGEX='(^|/)(\.env(\..+)?|config\.json|.*\.(db|db-wal|db-shm|sqlite|sqlite3|pem|key|p12|crt))$'

check_forbidden_files() {
  local files="$1"
  local bad=""
  while IFS= read -r f; do
    [[ -z "$f" ]] && continue
    [[ "$f" == ".env.example" || "$f" == */.env.example ]] && continue
    if [[ "$f" =~ $FORBIDDEN_REGEX ]]; then
      bad+=$'\n'"  - $f"
    fi
  done <<< "$files"
  if [[ -n "$bad" ]]; then
    printf 'ERROR: Forbidden secret/runtime files detected:%s\n' "$bad" >&2
    printf 'Remove them from git (git rm --cached <file>) and keep them ignored.\n' >&2
    exit 1
  fi
}

if ! command -v gitleaks >/dev/null 2>&1; then
  printf 'ERROR: gitleaks is not installed.\n' >&2
  printf 'Install it via: brew install gitleaks (macOS) or go install github.com/zricethezav/gitleaks/v8@latest\n' >&2
  exit 1
fi

case "$MODE" in
  --staged)
    staged="$(git diff --cached --name-only --diff-filter=ACMR)"
    check_forbidden_files "$staged"
    gitleaks git --staged --redact --no-banner --config .gitleaks.toml
    ;;
  --all)
    tracked="$(git ls-files)"
    check_forbidden_files "$tracked"
    gitleaks git --redact --no-banner --config .gitleaks.toml
    gitleaks dir --redact --no-banner --config .gitleaks.toml .
    ;;
  *)
    printf 'Usage: %s [--staged|--all]\n' "$0" >&2
    exit 2
    ;;
esac
