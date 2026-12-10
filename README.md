# Tema 4: DevSecOps – SAST i DAST u CI/CD pipelineu uz AI sanaciju ranjivosti

Mala web prodavnica radne opreme (FastAPI + SQLite) sa **namjerno ubačenim
sigurnosnim propustima** i GitHub Actions pipeline koji ih automatski pronalazi.

> ⚠️ Aplikacija je namjerno ranjiva. Pokreće se isključivo lokalno
> (port vezan za `127.0.0.1`) ili unutar CI okruženja. Nikad je ne
> postavljajte na javni server.

## Šta pipeline radi

Na svaki push na `main`, svaki pull request i ručno pokretanje:

| Job | Alat | Vrsta | Izlaz |
|---|---|---|---|
| `tests` | pytest | funkcionalni + sigurnosni testovi | JUnit XML |
| `semgrep` | Semgrep (Docker) | SAST | SARIF → Security tab, JSON |
| `codeql` | GitHub CodeQL | SAST | SARIF → Security tab (+ Copilot Autofix) |
| `trivy` | Trivy (Docker) | SCA: biblioteke, tajne, Dockerfile, image | SARIF → Security tab, JSON |
| `dast` | OWASP ZAP (Docker) | DAST: baseline (pasivni) + API scan (aktivni) | HTML, JSON, Markdown |
| `summary` | `scripts/summarize.py` | sažetak + quality gate | tabela na stranici pokretanja |

Svi izvještaji se čuvaju kao artifacti, a `security-reports-all` ih ima sve na jednom mjestu.

## Struktura

```
app/                    ranjiva aplikacija (main.py, db.py, requirements.txt)
tests/                  test_functional.py (regresija) + test_security.py (dokaz ranjivosti)
.semgrep/               vlastita Semgrep pravila
.zap/rules.tsv          ZAP: koja pravila ignorisati / tretirati kao FAIL
scripts/                wait-for-app.sh, scan-local.sh, summarize.py
docs/                   RANJIVOSTI.md, AI-SANACIJA-PREDLOZAK.md, PROMPT-ZA-CLAUDE-CODE.md
Dockerfile, docker-compose.yml
.github/workflows/security.yml
```

## Brzi start (lokalno)

```bash
# Aplikacija u Dockeru -> http://localhost:8000 i http://localhost:8000/docs
docker compose up --build

# Testovi bez Dockera
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -m "not security"      # funkcionalni: moraju proći
pytest -m security            # sigurnosni: na ranjivoj verziji padaju (očekivano)

# Kompletan sken kao u pipelineu (treba samo Docker)
bash scripts/scan-local.sh            # sve
bash scripts/scan-local.sh dast       # samo jedan korak
```

Test korisnici: `alice / alice123`, `bob / bob123`.

## Tok rada po fazama

### Faza 1: skeniranje ranjive verzije
1. Napravite **javni** GitHub repo. CodeQL, Security tab i Copilot Autofix su besplatni samo za javne repozitorije.
2. Push na `main` i provjerite da su svi jobovi prošli (zeleno), a gate isključen.
3. `git tag v1-ranjivo && git push --tags`
4. Preuzmite artifact `security-reports-all`. To su izvještaji "prije".

### Faza 2: AI sanacija
Za svaku ranjivost posebna grana i pull request:
```bash
git checkout -b fix/sqli
# AI prompt -> primjena zakrpe -> lokalno: pytest
git commit -am "fix: SQL injection u /search (AI zakrpa + ručne korekcije)"
git push -u origin fix/sqli   # otvorite PR, pipeline se pokreće na PR-u
```
Sve dokumentujte po `docs/AI-SANACIJA-PREDLOZAK.md`.

### Faza 3: verifikacija
1. Spojite sve PR-ove u `main`.
2. Uključite gate: Settings → Secrets and variables → Actions → **Variables** → `SECURITY_GATE` = `true`.
3. Pipeline mora biti zelen **sa uključenim gateom**: nema nalaza visokog rizika, svi funkcionalni i sigurnosni testovi prolaze.
4. `git tag v2-zakrpljeno && git push --tags` i preuzmite izvještaje "poslije".

## Podešavanja repozitorija

- **Settings → Code security:** uključite *Dependabot alerts* (drugi SCA izvor za poređenje sa Trivyjem). **Ne uključujte** *CodeQL default setup*, jer se sudara sa `codeql` jobom.
- **Settings → Secrets → Actions:** opcionalno `JWT_SECRET` (nakon zakrpe V2). Bez njega CI koristi testnu vrijednost.
- **Settings → Branches:** branch protection za `main` sa obaveznim checkovima `Funkcionalni i sigurnosni testovi` i `Sazetak i quality gate`.

## Zašto se alati pokreću kao Docker imagei, a ne kao akcije

U martu 2026. napadači su prepisali gotovo sve verzijske tagove akcije
`aquasecurity/trivy-action` i kroz nju krali tajne iz CI pipelinea
(CVE-2026-33634). Zato:
- Semgrep, Trivy i ZAP se pokreću direktno iz zvaničnih Docker imagea sa fiksnom verzijom;
- Trivy je na `0.69.3`, posljednjoj verziji prije kompromitacije;
- Trivy skenira image iz `.tar` fajla, a ne preko Docker socketa;
- jedine akcije u workflowu su GitHubove službene, a preporuka je pinati ih na commit SHA.

To je ujedno dobar primjer za izvještaj iz kategorije **A03 Software Supply Chain Failures**.

## Podjela posla (prijedlog)

| Član | Glavni zadatak | AI sanacija |
|---|---|---|
| 1 | Aplikacija, Docker, testovi | V1 SQL injection |
| 2 | Pipeline, Semgrep, CodeQL | V2 Hardcoded secret |
| 3 | Trivy, ZAP, summary | V10 Ranjiva biblioteka |
| 4 | Izvještaj, tabele, prezentacija | V4–V6 Konfiguracija |
