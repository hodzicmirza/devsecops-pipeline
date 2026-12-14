#!/usr/bin/env python3
"""Prijava u aplikaciju prije autentificiranog ZAP skena i provjera da prijava radi.

Dvije komande:

  login --out FAJL
      1. Salje POST na ZAP_AUTH_LOGIN_PATH sa podacima iz ZAP_AUTH_CREDENTIALS.
      2. Iz odgovora uzima token (bearer) ili kolacice (cookie).
      3. Ako je zadan ZAP_AUTH_VERIFY_PATH, provjerava da je ta putanja
         BEZ prijave odbijena (401/403/3xx), a SA prijavom dostupna (2xx).
         Ako prijava ne prolazi, skripta pada: autentificirani sken bez
         vazece prijave bi bio obican anonimni sken pod pogresnim imenom.
      4. U FAJL upisuje ZAP_AUTH_HEADER, ZAP_AUTH_HEADER_VALUE i
         ZAP_AUTH_HEADER_SITE, u formatu za docker --env-file. ZAP ove
         varijable sam cita i dodaje header na svaki zahtjev prema aplikaciji.

  check --env-file FAJL
      Nakon skena ponovo provjerava ZAP_AUTH_VERIFY_PATH sa istim headerom.
      Aktivni sken moze odjaviti korisnika ili ponistiti sesiju; tada su
      rezultati djelimicni, pa se ispisuje upozorenje (sken se ne obara).

Konfiguracija (environment varijable):
  ZAP_AUTH_CREDENTIALS   JSON objekat, npr. {"username":"alice","password":"..."} (obavezno)
  ZAP_AUTH_LOGIN_PATH    putanja za prijavu (podrazumijevano /login)
  ZAP_AUTH_LOGIN_FORMAT  json | form: kako se salju podaci za prijavu (json)
  ZAP_AUTH_TYPE          bearer | cookie (bearer)
  ZAP_AUTH_TOKEN_FIELD   polje sa tokenom u JSON odgovoru, tacka za ugnijezdeno,
                         npr. data.token (access_token); samo za bearer
  ZAP_AUTH_VERIFY_PATH   zasticena putanja za provjeru prijave (opcionalno,
                         ali preporuceno), npr. /orders/1

Token se nikad ne ispisuje; u GitHub Actions se dodatno maskira u logu.
Koristi samo standardnu biblioteku.
"""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 30


def log(msg: str) -> None:
    print(msg, file=sys.stderr)


def fail(msg: str) -> "None":
    if os.environ.get("GITHUB_ACTIONS"):
        print(f"::error title=ZAP prijava::{msg}")
    log(f"GRESKA: {msg}")
    sys.exit(1)


def warn(msg: str) -> None:
    if os.environ.get("GITHUB_ACTIONS"):
        print(f"::warning title=ZAP prijava::{msg}")
    log(f"UPOZORENJE: {msg}")


def mask(value: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") and value:
        print(f"::add-mask::{value}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Za provjeru: preusmjerenje (npr. na /login) znaci "odbijeno"."""

    def redirect_request(self, *args, **kwargs):  # noqa: D401
        return None


def status_of(url: str, headers: dict[str, str]) -> int:
    opener = urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code
    except urllib.error.URLError as e:
        fail(f"{url} nije dostupan: {e.reason}")
    return 0


def dig(data, path: str):
    for part in path.split("."):
        if not isinstance(data, dict) or part not in data:
            return None
        data = data[part]
    return data


def do_login(base_url: str) -> tuple[str, str]:
    raw = os.environ.get("ZAP_AUTH_CREDENTIALS", "").strip()
    if not raw:
        fail("ZAP_AUTH_CREDENTIALS nije postavljen (secret zap-auth-credentials).")
    try:
        creds = json.loads(raw)
    except json.JSONDecodeError:
        fail("ZAP_AUTH_CREDENTIALS mora biti JSON objekat, npr. {\"username\":\"u\",\"password\":\"p\"}.")
    if not isinstance(creds, dict):
        fail("ZAP_AUTH_CREDENTIALS mora biti JSON objekat.")

    login_path = os.environ.get("ZAP_AUTH_LOGIN_PATH") or "/login"
    fmt = (os.environ.get("ZAP_AUTH_LOGIN_FORMAT") or "json").lower()
    auth_type = (os.environ.get("ZAP_AUTH_TYPE") or "bearer").lower()
    url = base_url + login_path

    if fmt == "json":
        body = json.dumps(creds).encode()
        ctype = "application/json"
    elif fmt == "form":
        body = urllib.parse.urlencode(creds).encode()
        ctype = "application/x-www-form-urlencoded"
    else:
        fail(f"ZAP_AUTH_LOGIN_FORMAT mora biti json ili form, a ne '{fmt}'.")

    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    req = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": ctype})
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            code, payload = resp.status, resp.read()
    except urllib.error.HTTPError as e:
        fail(f"POST {login_path} je vratio HTTP {e.code}. Provjerite korisnicko ime i lozinku.")
    except urllib.error.URLError as e:
        fail(f"{url} nije dostupan: {e.reason}")
    log(f"Prijava: POST {login_path} -> HTTP {code}")

    if auth_type == "bearer":
        field = os.environ.get("ZAP_AUTH_TOKEN_FIELD") or "access_token"
        try:
            token = dig(json.loads(payload), field)
        except (json.JSONDecodeError, UnicodeDecodeError):
            token = None
        if not isinstance(token, str) or not token:
            fail(f"U odgovoru na POST {login_path} nema polja '{field}' sa tokenom.")
        mask(token)
        return "Authorization", f"Bearer {token}"
    if auth_type == "cookie":
        cookies = [f"{c.name}={c.value}" for c in jar]
        if not cookies:
            fail(f"POST {login_path} nije postavio nijedan kolacic (Set-Cookie).")
        for c in jar:
            mask(c.value)
        return "Cookie", "; ".join(cookies)
    fail(f"ZAP_AUTH_TYPE mora biti bearer ili cookie, a ne '{auth_type}'.")
    return "", ""


def verify(base_url: str, header: str, value: str, after_scan: bool = False) -> None:
    path = os.environ.get("ZAP_AUTH_VERIFY_PATH", "")
    if not path:
        if not after_scan:
            warn("ZAP_AUTH_VERIFY_PATH nije zadan, pa se ne provjerava da prijava zaista daje pristup.")
        return
    anon = status_of(base_url + path, {})
    authed = status_of(base_url + path, {header: value})
    log(f"Provjera {path}: bez prijave HTTP {anon}, sa prijavom HTTP {authed}")
    if not 200 <= authed < 300:
        msg = f"{path} sa prijavom vraca HTTP {authed}, a ocekuje se 2xx."
        if after_scan:
            warn(msg + " Sesija je vjerovatno istekla ili je sken odjavio korisnika; dio skena je mozda radjen bez prijave.")
            return
        fail(msg + " Prijava ne daje pristup.")
    if 200 <= anon < 300 and not after_scan:
        warn(f"{path} je dostupan i BEZ prijave (HTTP {anon}), pa ne dokazuje da prijava radi. Zadajte zasticenu putanju.")
    if not after_scan:
        log("Prijava radi: zasticena putanja je dostupna samo sa prijavom.")
    else:
        log("Prijava je i dalje vazeca nakon skena.")


def read_env_file(path: str) -> dict[str, str]:
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            key, sep, val = line.rstrip("\n").partition("=")
            if sep:
                out[key] = val
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_login = sub.add_parser("login")
    p_login.add_argument("--base-url", required=True, help="npr. http://localhost:8000")
    p_login.add_argument("--site", required=True, help="ime hosta kojem ZAP salje header (bez porta)")
    p_login.add_argument("--out", required=True, help="env-file za docker run")
    p_check = sub.add_parser("check")
    p_check.add_argument("--base-url", required=True)
    p_check.add_argument("--env-file", required=True)
    args = ap.parse_args()

    base = args.base_url.rstrip("/")
    if args.cmd == "login":
        header, value = do_login(base)
        verify(base, header, value)
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"ZAP_AUTH_HEADER={header}\n")
            fh.write(f"ZAP_AUTH_HEADER_VALUE={value}\n")
            fh.write(f"ZAP_AUTH_HEADER_SITE={args.site}\n")
        log(f"ZAP ce slati header '{header}' samo prema {args.site}.")
    else:
        env = read_env_file(args.env_file)
        verify(base, env["ZAP_AUTH_HEADER"], env["ZAP_AUTH_HEADER_VALUE"], after_scan=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
