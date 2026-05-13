#!/usr/bin/env bash
set -euo pipefail

OUTPUT=""
FORCE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--output)
      OUTPUT="$2"
      shift 2
      ;;
    -f|--force)
      FORCE=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--output path] [--force]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
PROJECT="$REPO_ROOT/Tools/CertificateProvisioner/CertificateProvisioner.csproj"

if [[ -z "$OUTPUT" ]]; then
  OUTPUT="$SCRIPT_DIR/../certs"
fi

mkdir -p "$OUTPUT"

ARGS=(--output "$OUTPUT")
if [[ $FORCE -eq 1 ]]; then
  ARGS+=(--force)
fi

echo "Ensuring certificate assets at $OUTPUT"
dotnet run --project "$PROJECT" -- "${ARGS[@]}"

