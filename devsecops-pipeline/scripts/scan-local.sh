#!/usr/bin/env bash
# Pokrece ISTE skenove kao reusable workflow (devsecops-pipeline.yml), ali
# lokalno. Treba samo Docker (i python3 za sazetak).
#
# Skenira projekat u TRENUTNOM folderu, pa radi i za druge repozitorije:
#   cd ~/moj-projekat
#   bash /putanja/do/devsecops-pipeline/scripts/scan-local.sh
#
# Upotreba:
#   bash devsecops-pipeline/scripts/scan-local.sh            # sve
#   bash devsecops-pipeline/scripts/scan-local.sh semgrep    # tests|semgrep|trivy|dast|summary
#
# Podesavanje preko environment varijabli (iste vrijednosti kao inputi
# workflowa; podrazumijevane odgovaraju demo aplikaciji u ovom repou):
#   SEMGREP_CONFIGS   "p/owasp-top-ten p/python p/secrets"
#   SEMGREP_CUSTOM    .semgrep/custom-rules.yml (koristi se ako postoji)
#   SEMGREP_TARGETS   "app/" ako postoji folder app/, inace "."
#   DOCKERFILE        Dockerfile
#   APP_PORT          8000
#   HEALTH_PATH       /health
#   OPENAPI_PATH      /openapi.json (treba za api i api-auth)
#   ZAP_SCANS         "baseline full api api-auth" (lista, vidi zap-scan.sh)
#   ZAP_MAX_MINUTES   10 (gornja granica aktivnog dijela jednog skena)
#   ZAP_RULES         .zap/rules.tsv (koristi se ako postoji)
#   ZAP_AUTH_CREDENTIALS  JSON za prijavu, npr. '{"username":"alice","password":"alice123"}'
#                     (bez njega se *-auth skenovi preskacu)
#   ZAP_AUTH_LOGIN_PATH /login, ZAP_AUTH_LOGIN_FORMAT json, ZAP_AUTH_TYPE bearer,
#   ZAP_AUTH_TOKEN_FIELD access_token, ZAP_AUTH_VERIFY_PATH /orders/1
#   APP_ENV_FILE      fajl sa KLJUC=vrijednost za aplikaciju (opcionalno)
#   SECURITY_GATE     false
#
# Izvjestaji idu u ./reports/
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(pwd)"

SEMGREP_IMAGE="${SEMGREP_IMAGE:-semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40}"
TRIVY_IMAGE="${TRIVY_IMAGE:-aquasec/trivy:0.69.3@sha256:bcc376de8d77cfe086a917230e818dc9f8528e3c852f7b1aff648949b6258d1c}"
ZAP_IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c}"

SEMGREP_CONFIGS="${SEMGREP_CONFIGS:-p/owasp-top-ten p/python p/secrets}"
SEMGREP_CUSTOM="${SEMGREP_CUSTOM:-.semgrep/custom-rules.yml}"
if [[ -d app ]]; then default_targets="app/"; else default_targets="."; fi
SEMGREP_TARGETS="${SEMGREP_TARGETS:-$default_targets}"
DOCKERFILE="${DOCKERFILE:-Dockerfile}"
APP_IMAGE="${APP_IMAGE:-devsecops-app:local}"
APP_PORT="${APP_PORT:-8000}"
APP_URL="http://localhost:${APP_PORT}"
HEALTH_PATH="${HEALTH_PATH:-/health}"
OPENAPI_PATH="${OPENAPI_PATH-/openapi.json}"
ZAP_RULES="${ZAP_RULES:-.zap/rules.tsv}"
ZAP_SCANS="${ZAP_SCANS:-baseline full api api-auth}"
ZAP_MAX_MINUTES="${ZAP_MAX_MINUTES:-10}"
ZAP_AUTH_LOGIN_PATH="${ZAP_AUTH_LOGIN_PATH:-/login}"
ZAP_AUTH_LOGIN_FORMAT="${ZAP_AUTH_LOGIN_FORMAT:-json}"
ZAP_AUTH_TYPE="${ZAP_AUTH_TYPE:-bearer}"
ZAP_AUTH_TOKEN_FIELD="${ZAP_AUTH_TOKEN_FIELD:-access_token}"
ZAP_AUTH_VERIFY_PATH="${ZAP_AUTH_VERIFY_PATH-/orders/1}"
STEP="${1:-all}"

mkdir -p reports

run_tests() {
  echo "==> Testovi (u Docker kontejneru sa Pythonom 3.12)"
  if [[ ! -f requirements-dev.txt ]]; then
    echo "Nema requirements-dev.txt, preskacem testove."
    return 0
  fi
  # --user: izvjestaji pripadaju vama, a ne root korisniku.
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$PROJECT_DIR:/src" -w /src python:3.12-slim bash -c '
    pip install -q --user -r requirements-dev.txt &&
    export PATH="$HOME/.local/bin:$PATH" &&
    { pytest -m "not security" --junitxml=reports/junit-functional.xml -q;
      pytest -m security --junitxml=reports/junit-security.xml -q || true; }'
}

run_semgrep() {
  echo "==> SAST: Semgrep"
  local args=()
  for c in $SEMGREP_CONFIGS; do args+=(--config "$c"); done
  [[ -f "$SEMGREP_CUSTOM" ]] && args+=(--config "$SEMGREP_CUSTOM")
  # shellcheck disable=SC2086 # SEMGREP_TARGETS je namjerno lista
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$PROJECT_DIR:/src" -w /src "$SEMGREP_IMAGE" \
    semgrep scan "${args[@]}" \
      --metrics=off \
      --sarif-output=reports/semgrep.sarif \
      --json-output=reports/semgrep.json \
      $SEMGREP_TARGETS
}

run_trivy() {
  echo "==> SCA: Trivy"
  # Kes (baza ranjivosti) je u docker volumeu trivy-cache, pa se baza
  # preuzima samo prvi put. Trivy u kontejneru radi kao root; na kraju se
  # vlasnistvo nad izvjestajima vraca vama (chown iz istog imagea).
  docker volume create trivy-cache >/dev/null
  local trivy=(docker run --rm -v trivy-cache:/cache -v "$PROJECT_DIR/reports:/reports")
  "${trivy[@]}" -v "$PROJECT_DIR:/src:ro" "$TRIVY_IMAGE" fs \
    --cache-dir /cache --scanners vuln,secret,misconfig \
    --format json --output /reports/trivy-fs.json /src
  "${trivy[@]}" "$TRIVY_IMAGE" convert \
    --format sarif --output /reports/trivy-fs.sarif /reports/trivy-fs.json

  if [[ -f "$DOCKERFILE" ]]; then
    docker build -f "$DOCKERFILE" -t "$APP_IMAGE" .
    local tar
    tar="$(mktemp --suffix=.tar)"
    docker save "$APP_IMAGE" -o "$tar"
    "${trivy[@]}" -v "$tar:/image.tar:ro" "$TRIVY_IMAGE" image \
      --cache-dir /cache --input /image.tar --ignore-unfixed \
      --format json --output /reports/trivy-image.json
    "${trivy[@]}" "$TRIVY_IMAGE" convert \
      --format sarif --output /reports/trivy-image.sarif /reports/trivy-image.json
    rm -f "$tar"
  fi
  docker run --rm -v "$PROJECT_DIR/reports:/reports" --entrypoint chown "$TRIVY_IMAGE" \
    -R "$(id -u):$(id -g)" /reports
}

start_app() {
  docker rm -f devsecops-app >/dev/null 2>&1 || true
  local env_args=(-e "JWT_SECRET=${JWT_SECRET:-lokalni-test-kljuc}")
  [[ -n "${APP_ENV_FILE:-}" ]] && env_args=(--env-file "$APP_ENV_FILE")
  docker run -d --name devsecops-app -p "127.0.0.1:${APP_PORT}:${APP_PORT}" \
    "${env_args[@]}" "$APP_IMAGE" >/dev/null
  bash "$SCRIPT_DIR/wait-for-app.sh" "$APP_URL$HEALTH_PATH" 90 devsecops-app
}

stop_app() {
  docker logs devsecops-app > "reports/app-$1.log" 2>&1 || true
  docker rm -f devsecops-app >/dev/null 2>&1 || true
}

run_dast() {
  echo "==> DAST: OWASP ZAP ($ZAP_SCANS)"
  if [[ ! -f "$DOCKERFILE" ]]; then
    echo "Nema $DOCKERFILE, preskacem DAST."
    return 0
  fi
  docker build -f "$DOCKERFILE" -t "$APP_IMAGE" .
  export APP_URL ZAP_IMAGE OPENAPI_PATH ZAP_RULES ZAP_MAX_MINUTES REPORTS_DIR=reports
  export ZAP_AUTH_LOGIN_PATH ZAP_AUTH_LOGIN_FORMAT ZAP_AUTH_TYPE ZAP_AUTH_TOKEN_FIELD ZAP_AUTH_VERIFY_PATH
  local scan failed=()
  # Kao u CI-ju: svaki sken dobija svjezu instancu aplikacije.
  for scan in $ZAP_SCANS; do
    if [[ "$scan" == *-auth && -z "${ZAP_AUTH_CREDENTIALS:-}" ]]; then
      echo "==> Preskacem $scan: ZAP_AUTH_CREDENTIALS nije postavljen."
      continue
    fi
    start_app
    if ! ZAP_AUTH_CREDENTIALS="${ZAP_AUTH_CREDENTIALS:-}" bash "$SCRIPT_DIR/zap-scan.sh" "$scan"; then
      failed+=("$scan")
    fi
    stop_app "$scan"
  done
  if ((${#failed[@]})); then
    echo "ZAP skenovi koji nisu uspjeli: ${failed[*]}"
    return 1
  fi
}

run_summary() {
  echo "==> Sazetak"
  python3 "$SCRIPT_DIR/summarize.py" reports --output reports/SUMMARY.md --gate "${SECURITY_GATE:-false}"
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
