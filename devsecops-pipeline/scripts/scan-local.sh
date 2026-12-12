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
#   OPENAPI_PATH      /openapi.json (prazno = samo ZAP baseline)
#   ZAP_RULES         .zap/rules.tsv (koristi se ako postoji)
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

run_dast() {
  echo "==> DAST: OWASP ZAP"
  if [[ ! -f "$DOCKERFILE" ]]; then
    echo "Nema $DOCKERFILE, preskacem DAST."
    return 0
  fi
  docker build -f "$DOCKERFILE" -t "$APP_IMAGE" .
  docker rm -f devsecops-app >/dev/null 2>&1 || true
  local env_args=(-e "JWT_SECRET=${JWT_SECRET:-lokalni-test-kljuc}")
  [[ -n "${APP_ENV_FILE:-}" ]] && env_args=(--env-file "$APP_ENV_FILE")
  docker run -d --name devsecops-app -p "127.0.0.1:${APP_PORT}:${APP_PORT}" \
    "${env_args[@]}" "$APP_IMAGE" >/dev/null
  trap 'docker logs devsecops-app > reports/app.log 2>&1 || true; docker rm -f devsecops-app >/dev/null 2>&1 || true' RETURN

  bash "$SCRIPT_DIR/wait-for-app.sh" "$APP_URL$HEALTH_PATH" 90 devsecops-app
  local rules=()
  if [[ -f "$ZAP_RULES" ]]; then
    cp "$ZAP_RULES" reports/rules.tsv
    rules=(-c rules.tsv)
  fi
  chmod 777 reports

  # Na Linuxu --network host radi direktno. Na Docker Desktopu (Windows/Mac)
  # host mreza ne radi isto, pa ZAP gadja host.docker.internal.
  local net=(--network host) target="$APP_URL"
  if [[ "$(uname -s)" != "Linux" ]]; then
    net=(--add-host host.docker.internal:host-gateway)
    target="${APP_URL/localhost/host.docker.internal}"
  fi

  set +e
  docker run --rm "${net[@]}" -v "$PROJECT_DIR/reports:/zap/wrk:rw" "$ZAP_IMAGE" \
    zap-baseline.py -t "$target" "${rules[@]}" \
    -r zap-baseline.html -J zap-baseline.json -w zap-baseline.md
  echo "ZAP baseline exit code: $?"
  if [[ -n "$OPENAPI_PATH" ]]; then
    docker run --rm "${net[@]}" -v "$PROJECT_DIR/reports:/zap/wrk:rw" "$ZAP_IMAGE" \
      zap-api-scan.py -t "$target$OPENAPI_PATH" -f openapi "${rules[@]}" \
      -r zap-api.html -J zap-api.json -w zap-api.md
    echo "ZAP API scan exit code: $?"
  fi
  set -e
  rm -f reports/rules.tsv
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
