#!/usr/bin/env bash
# Pokrece JEDAN OWASP ZAP sken nad aplikacijom koja vec radi na $APP_URL.
# Koriste ga i reusable workflow (dast job, jedan sken po jobu) i
# scan-local.sh (skenovi jedan za drugim), pa su lokalni i CI sken isti.
#
# Upotreba: zap-scan.sh <sken>
#
# Skenovi:
#   baseline   pasivni: spider + pasivna pravila, bez napada, bez prijave
#   full       aktivni: spider + napadi (SQLi, XSS, ...) na pronadjene stranice
#   api        aktivni: napadi na svaki endpoint iz OpenAPI specifikacije
#   api-auth   kao api, ali sa prijavljenim korisnikom (token/kolacic)
#   full-auth  kao full, ali sa prijavljenim korisnikom
#
# Environment varijable:
#   APP_URL            adresa aplikacije, npr. http://localhost:8000 (obavezno)
#   ZAP_IMAGE          ZAP Docker image, pinan na digest (obavezno)
#   REPORTS_DIR        gdje idu izvjestaji (reports)
#   OPENAPI_PATH       putanja OpenAPI specifikacije (obavezno za api i api-auth)
#   ZAP_RULES          rules.tsv (koristi se ako fajl postoji)
#   ZAP_MAX_MINUTES    gornja granica trajanja aktivnog dijela skena (10)
#   ZAP_AUTH_*         podesavanja prijave za *-auth skenove, vidi zap-login.py
#
# Izvjestaji: zap-<sken>.html, zap-<sken>.json, zap-<sken>.md
#
# Izlazni kod: 0 kad je sken zavrsen (i kad ima nalaza: o tome odlucuje
# quality gate u summarize.py), 1 kad sken ili prijava nisu uspjeli.
set -euo pipefail

SCAN="${1:?Navedite sken: baseline|full|api|api-auth|full-auth}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
: "${APP_URL:?APP_URL nije postavljen}"
: "${ZAP_IMAGE:?ZAP_IMAGE nije postavljen}"
REPORTS_DIR="${REPORTS_DIR:-reports}"
OPENAPI_PATH="${OPENAPI_PATH:-}"
ZAP_RULES="${ZAP_RULES:-.zap/rules.tsv}"
ZAP_MAX_MINUTES="${ZAP_MAX_MINUTES:-10}"

err() {
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then echo "::error title=ZAP $SCAN::$1"; fi
  echo "GRESKA: $1" >&2
  exit 1
}

auth=false
path=""
extra=()
case "$SCAN" in
  baseline) script=zap-baseline.py ;;
  full) script=zap-full-scan.py ;;
  full-auth) script=zap-full-scan.py; auth=true ;;
  api | api-auth)
    script=zap-api-scan.py
    [[ -n "$OPENAPI_PATH" ]] || err "sken '$SCAN' trazi openapi-path (OPENAPI_PATH)."
    path="$OPENAPI_PATH"
    extra=(-f openapi)
    [[ "$SCAN" == api-auth ]] && auth=true
    ;;
  *) err "nepoznat sken '$SCAN' (baseline|full|api|api-auth|full-auth)" ;;
esac

# Aktivni skenovi mogu trajati dugo; ovo ih ogranicava.
if [[ "$script" != zap-baseline.py ]]; then
  extra+=(-z "-config scanner.maxScanDurationInMins=$ZAP_MAX_MINUTES")
fi

# Na Linuxu (i GitHub runneru) ZAP koristi host mrezu i gadja localhost.
# Na Docker Desktopu (macOS/Windows) to ne radi, pa gadja host.docker.internal.
net=(--network host)
zap_url="$APP_URL"
if [[ "$(uname -s)" != "Linux" ]]; then
  net=(--add-host host.docker.internal:host-gateway)
  zap_url="${APP_URL/localhost/host.docker.internal}"
  zap_url="${zap_url/127.0.0.1/host.docker.internal}"
fi
# Samo ime hosta (bez sheme i porta): ZAP poredi ZAP_AUTH_HEADER_SITE sa
# imenom hosta zahtjeva i salje header za prijavu samo tom hostu.
site="${zap_url#*://}"
site="${site%%/*}"
site="${site%%:*}"

mkdir -p "$REPORTS_DIR"
reports_abs="$(cd "$REPORTS_DIR" && pwd)"
# ZAP u kontejneru radi kao korisnik "zap" i mora moci pisati ovdje.
chmod 777 "$reports_abs"

rules=()
if [[ -f "$ZAP_RULES" ]]; then
  cp "$ZAP_RULES" "$reports_abs/rules.tsv"
  rules=(-c rules.tsv)
fi

# Prijava: token/kolacic ide u env-file van foldera sa izvjestajima, pa se
# ne pojavljuje ni u komandnoj liniji, ni u logu, ni u artifactu.
auth_args=()
env_file=""
cleanup() {
  [[ -n "$env_file" ]] && rm -f "$env_file"
  rm -f "$reports_abs/rules.tsv"
}
trap cleanup EXIT
if $auth; then
  env_file="$(mktemp "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/zap-auth.XXXXXX")"
  echo "==> Prijava za sken $SCAN"
  python3 "$SCRIPT_DIR/zap-login.py" login --base-url "$APP_URL" --site "$site" --out "$env_file" \
    || err "prijava nije uspjela, autentificirani sken se ne pokrece."
  auth_args=(--env-file "$env_file")
fi

echo "==> ZAP $SCAN ($script) -> $zap_url$path"
set +e
docker run --rm "${net[@]}" "${auth_args[@]}" \
  -v "$reports_abs:/zap/wrk:rw" \
  "$ZAP_IMAGE" "$script" \
  -t "$zap_url$path" "${extra[@]}" "${rules[@]}" \
  -r "zap-$SCAN.html" -J "zap-$SCAN.json" -w "zap-$SCAN.md"
code=$?
set -e
echo "ZAP $SCAN exit code: $code (0 = ok, 1 = FAIL nalazi, 2 = WARN nalazi, 3 = greska)"

if $auth; then
  python3 "$SCRIPT_DIR/zap-login.py" check --base-url "$APP_URL" --env-file "$env_file" || true
fi

[[ "$code" -le 2 ]] || err "ZAP sken nije uspio (exit code $code)."
[[ -f "$reports_abs/zap-$SCAN.json" ]] || err "ZAP nije napravio zap-$SCAN.json."
