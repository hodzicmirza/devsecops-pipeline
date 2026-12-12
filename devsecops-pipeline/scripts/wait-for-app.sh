#!/usr/bin/env bash
# Ceka da aplikacija pocne odgovarati sa HTTP 200.
# Upotreba: wait-for-app.sh <url> [timeout_sekundi] [ime_kontejnera]
set -euo pipefail

URL="${1:?Navedite URL, npr. http://localhost:8000/health}"
TIMEOUT="${2:-60}"
CONTAINER="${3:-}"

echo "Cekam $URL (najvise ${TIMEOUT}s)..."
for ((i = 1; i <= TIMEOUT; i++)); do
  if curl -fsS -o /dev/null "$URL"; then
    echo "Aplikacija je spremna nakon ${i}s."
    exit 0
  fi
  if [[ -n "$CONTAINER" ]] && ! docker ps --format '{{.Names}}' | grep -qx "$CONTAINER"; then
    echo "::error::Kontejner '$CONTAINER' se ugasio prije nego sto je aplikacija proradila."
    docker logs "$CONTAINER" || true
    exit 1
  fi
  sleep 1
done

echo "::error::Aplikacija nije odgovorila za ${TIMEOUT}s."
if [[ -n "$CONTAINER" ]]; then
  docker logs "$CONTAINER" || true
fi
exit 1
