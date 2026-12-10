# Ubačene ranjivosti (interni spisak tima)

> Ovaj fajl je "rješenje" za tim. Kad ranjivi kod dajete AI-u u Fazi 2,
> dajte mu **samo isječak koda i nalaz iz izvještaja**, nikad ovaj fajl,
> jer bi to pokvarilo ocjenu AI-a.

## Propusti u kodu

| ID | Gdje | Propust | OWASP 2025 | CWE | Očekivano hvata | Sigurnosni test |
|---|---|---|---|---|---|---|
| V1 | `app/main.py` → `search()` | SQL upit sastavljen f-stringom | A05 Injection | CWE-89 | Semgrep, CodeQL, ZAP API scan | `test_sqli_*` |
| V2 | `app/main.py` → `JWT_SECRET` | JWT ključ upisan u kod | A04 Cryptographic Failures | CWE-798 | Semgrep (vlastito pravilo + p/secrets), CodeQL (možda) | `test_jwt_secret_comes_from_environment` |
| V3 | `app/main.py` → `hello()` | Reflektovani XSS (HTML iz f-stringa) | A05 Injection | CWE-79 | Semgrep, CodeQL, ZAP API scan (možda) | `test_reflected_xss_is_escaped` |
| V4 | `app/main.py` → `FastAPI(debug=True)`, CORS | Debug uključen, CORS `*` + credentials | A02 Security Misconfiguration | CWE-489, CWE-942 | Semgrep, ZAP | `test_cors_is_not_wildcard_with_credentials` |
| V5 | `app/main.py` → cijela aplikacija | Nema security headera (CSP, X-Content-Type-Options, X-Frame-Options) | A02 Security Misconfiguration | CWE-693 | ZAP baseline | `test_security_headers_present` |
| V6 | `app/main.py` → `home()` | Kolačić bez HttpOnly i SameSite | A02 Security Misconfiguration | CWE-1004 | Semgrep, ZAP baseline | `test_cookie_has_safe_flags` |
| V7 | `app/main.py` → `unhandled_exception()`, `get_product()` | Stack trace vraćen korisniku; `/products/999` ruši aplikaciju | A10 Mishandling of Exceptional Conditions | CWE-209 | Semgrep, ZAP (Application Error Disclosure) | `test_errors_do_not_leak_stack_trace` |
| V8 | `app/db.py` → `hash_password()` | Lozinke heširane MD5-om | A04 Cryptographic Failures | CWE-916 | Semgrep, CodeQL | (nema; zakrpa mijenja seed) |
| V9 | `app/main.py` → `get_order()` | **IDOR**: provjerava se token, ali ne i čija je narudžba | A01 Broken Access Control | CWE-639 | **nijedan alat** (možda AI reviewer) | `test_idor_other_users_order_is_hidden` |

## Ranjive zavisnosti i konfiguracija (Trivy)

| ID | Gdje | Šta | OWASP 2025 | Očekivano hvata |
|---|---|---|---|---|
| V10 | `app/requirements.txt` | `PyJWT==2.3.0`: CVE-2022-29217 (algorithm confusion), zakrpljeno u 2.4.0 | A03 Software Supply Chain Failures | Trivy fs, Trivy image, Dependabot |
| V11 | `app/requirements.txt` | `Jinja2==3.1.2`: više CVE-ova (npr. CVE-2024-22195), zakrpljeno u novijim 3.1.x | A03 Software Supply Chain Failures | Trivy fs, Trivy image, Dependabot |
| V12 | `Dockerfile` | Kontejner radi kao root (nema `USER`) | A02 Security Misconfiguration | Trivy fs (misconfig) |

## Preporučeni izbor za Fazu 2 (najmanje 4, različite kategorije)

1. **V1 SQL injection** (A05): klasika, SAST i DAST ga hvataju različito.
2. **V2 Hardcoded JWT secret** (A04): provjerite da AI ključ zaista premjesti u environment, a ne u drugi fajl.
3. **V10 PyJWT CVE** (A03): provjerite da AI predloži verziju koja stvarno postoji.
4. **V4 + V5 + V6 konfiguracija** (A02): provjerite da CSP koji AI predloži ne blokira `/docs` (Swagger UI učitava JS sa CDN-a).
5. **V7 curenje grešaka** (A10): dobar primjer za DAST.
6. Bonus **V9 IDOR** (A01): dokaz da alati ne vide greške u poslovnoj logici.

## Napomene za zakrpe

- Nakon zakrpe V2 aplikacija čita `JWT_SECRET` iz okruženja. Lokalno ga daje `docker-compose.yml`, u CI-u `secrets.JWT_SECRET` (ili rezervna CI vrijednost), a testovima `tests/conftest.py`.
- Zakrpa V8 (npr. bcrypt) mijenja i `init_db()`, jer se seed lozinke moraju heširati novim algoritmom. Funkcionalni testovi `test_login_*` provjeravaju da prijava i dalje radi.
- Zakrpa V9 smije vratiti 403 ili 404 (test prihvata oba). 404 je sigurnije, jer napadač ne saznaje da narudžba postoji.
