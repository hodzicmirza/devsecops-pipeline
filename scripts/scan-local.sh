#!/usr/bin/env bash
# Pokrece ISTE skenove kao GitHub Actions pipeline, ali lokalno (treba samo Docker).
# Korisno za debugiranje bez stalnog pushanja na GitHub.
#
# Upotreba:
#   bash scripts/scan-local.sh            # sve
#   bash scripts/scan-local.sh semgrep    # samo jedan korak: tests|semgrep|trivy|dast|summary
#
# Izvjestaji idu u ./reports/
set -euo pipefail

cd "$(dirname "$0")/.."

SEMGREP_IMAGE="${SEMGREP_IMAGE:-semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40}"
TRIVY_IMAGE="${TRIVY_IMAGE:-aquasec/trivy:0.69.3@sha256:bcc376de8d77cfe086a917230e818dc9f8528e3c852f7b1aff648949b6258d1c}"
ZAP_IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c}"
APP_IMAGE="${APP_IMAGE:-vuln-app:local}"
APP_URL="${APP_URL:-http://localhost:8000}"
STEP="${1:-all}"

mkdir -p reports

run_tests() {
  echo "==> Testovi (u Docker kontejneru sa Pythonom 3.12)"
  docker run --rm -v "$PWD:/src" -w /src python:3.12-slim bash -c '
    pip install -q -r requirements-dev.txt &&
    pytest -m "not security" --junitxml=reports/junit-functional.xml -q;
    pytest -m security --junitxml=reports/junit-security.xml -q || true'
}

run_semgrep() {
  echo "==> SAST: Semgrep"
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$PWD:/src" -w /src "$SEMGREP_IMAGE" \
    semgrep scan \
      --config p/owasp-top-ten --config p/python --config p/secrets \
      --config .semgrep/custom-rules.yml \
      --metrics=off \
      --sarif-output=reports/semgrep.sarif \
      --json-output=reports/semgrep.json \
      app/
}

run_trivy() {
  echo "==> SCA: Trivy"
  docker build -t "$APP_IMAGE" .
  docker volume create trivy-cache >/dev/null
  for fmt in sarif json; do
    docker run --rm -v "$PWD:/src" -v trivy-cache:/cache "$TRIVY_IMAGE" fs \
      --cache-dir /cache --scanners vuln,secret,misconfig \
      --format "$fmt" --output "/src/reports/trivy-fs.$fmt" /src
  done
  docker save "$APP_IMAGE" -o /tmp/app-image.tar
  for fmt in sarif json; do
    docker run --rm -v /tmp/app-image.tar:/image.tar:ro -v "$PWD/reports:/reports" \
      -v trivy-cache:/cache "$TRIVY_IMAGE" image \
      --cache-dir /cache --input /image.tar --ignore-unfixed \
      --format "$fmt" --output "/reports/trivy-image.$fmt"
  done
  rm -f /tmp/app-image.tar
}

run_dast() {
  echo "==> DAST: OWASP ZAP"
  docker build -t "$APP_IMAGE" .
  docker rm -f app >/dev/null 2>&1 || true
  docker run -d --name app -p 127.0.0.1:8000:8000 \
    -e JWT_SECRET="${JWT_SECRET:-lokalni-test-kljuc}" "$APP_IMAGE" >/dev/null
  trap 'docker logs app > reports/app.log 2>&1 || true; docker rm -f app >/dev/null 2>&1 || true' RETURN

  bash scripts/wait-for-app.sh "$APP_URL/health" 90 app
  cp .zap/rules.tsv reports/rules.tsv
  chmod 777 reports

  # Na Linuxu --network host radi direktno. Na Docker Desktopu (Windows/Mac)
  # host mreza ne radi isto, pa ZAP gadja host.docker.internal.
  local net=(--network host) target="$APP_URL"
  if [[ "$(uname -s)" != "Linux" ]]; then
    net=(--add-host host.docker.internal:host-gateway)
    target="${APP_URL/localhost/host.docker.internal}"
  fi

  set +e
  docker run --rm "${net[@]}" -v "$PWD/reports:/zap/wrk:rw" "$ZAP_IMAGE" \
    zap-baseline.py -t "$target" -c rules.tsv \
    -r zap-baseline.html -J zap-baseline.json -w zap-baseline.md
  echo "ZAP baseline exit code: $?"
  docker run --rm "${net[@]}" -v "$PWD/reports:/zap/wrk:rw" "$ZAP_IMAGE" \
    zap-api-scan.py -t "$target/openapi.json" -f openapi -c rules.tsv \
    -r zap-api.html -J zap-api.json -w zap-api.md
  echo "ZAP API scan exit code: $?"
  set -e
  rm -f reports/rules.tsv
}

run_summary() {
  echo "==> Sazetak"
  python3 scripts/summarize.py reports --output reports/SUMMARY.md --gate "${SECURITY_GATE:-false}"
}

case "$STEP" in
  tests) run_tests ;;
  semgrep) run_semgrep ;;
  trivy) run_trivy ;;
  dast) run_dast ;;
  summary) run_summary ;;
  all) run_tests; run_semgrep; run_trivy; run_dast; run_summary ;;
  *) echo "Nepoznat korak: $STEP (tests|semgrep|trivy|dast|summary|all)"; exit 2 ;;
esac
