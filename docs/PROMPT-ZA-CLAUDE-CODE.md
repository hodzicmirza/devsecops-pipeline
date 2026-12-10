# Prompt za lokalni Claude Code

Raspakujte projekat, otvorite terminal u njegovom folderu, pokrenite
`claude` i zalijepite tekst ispod.

---

```
Ovo je studentski DevSecOps projekat (Tema 4, ETF Sarajevo): FastAPI aplikacija
sa NAMJERNO ubačenim ranjivostima + GitHub Actions pipeline (Semgrep, CodeQL,
Trivy, OWASP ZAP). Pročitaj README.md i docs/RANJIVOSTI.md prije svega.

STROGA PRAVILA:
- NE popravljaj ranjivosti u app/ i ne mijenjaj tests/test_security.py.
  Ranjivosti su namjerne; njihovu sanaciju radimo ručno u Fazi 2 i dokumentujemo.
- Ne mijenjaj logiku pipelinea osim kako je navedeno ispod.
- Prije kreiranja GitHub repozitorija, pushanja ili mijenjanja podešavanja
  repozitorija pitaj me za potvrdu.

ZADACI:

1. Lokalna provjera
   - Napravi venv, instaliraj requirements-dev.txt i pokreni:
     pytest -m "not security"  -> svih 13 mora proći
     pytest -m security        -> svih 9 mora pasti (dokaz da ranjivosti postoje)
   - docker compose up --build -d, provjeri http://localhost:8000/health
     i http://localhost:8000/docs, pa docker compose down.
   - Pokreni bash scripts/scan-local.sh i provjeri reports/SUMMARY.md:
     Semgrep mora naći SQLi, JWT secret, XSS; Trivy mora naći PyJWT 2.3.0;
     ZAP mora proizvesti zap-baseline.html i zap-api.html.
     Ako neki korak ne radi na mom sistemu (npr. Docker Desktop mreža),
     popravi skriptu tako da radi i objasni mi šta je bio problem.

2. Pinanje na tačne verzije (supply chain zaštita)
   - U .github/workflows/security.yml zamijeni svaku akciju
     (actions/checkout, actions/setup-python, actions/upload-artifact,
     actions/download-artifact, github/codeql-action/*) punim commit SHA
     najnovijeg izdanja te glavne verzije, sa komentarom tag verzije, npr.
     uses: actions/checkout@<40-znakovni-sha> # v4.x.y
     SHA uzmi iz zvaničnog repozitorija (gh api ili git ls-remote), ne pogađaj.
   - Za SEMGREP_IMAGE, TRIVY_IMAGE i ZAP_IMAGE povuci image (docker pull),
     uzmi digest (docker inspect --format '{{index .RepoDigests 0}}')
     i upiši ga kao ime:tag@sha256:... U workflowu i u scripts/scan-local.sh.
     Za Trivy koristi isključivo 0.69.3 ili noviju verziju koju je Aqua
     Security zvanično označila sigurnom nakon incidenta CVE-2026-33634;
     NIKAD 0.69.4, 0.69.5 ni 0.69.6. Za ZAP umjesto "stable" upiši tačnu
     trenutnu verziju.
   - Provjeri workflow actionlintom ako je dostupan.

3. GitHub (tek nakon moje potvrde)
   - Inicijalizuj git, napravi JAVNI repo "devsecops-tema4" (gh repo create),
     push na main.
   - Prati prvo pokretanje (gh run watch). Svi jobovi moraju biti zeleni,
     a summary mora pokazati nalaze uz isključen gate. Ako neki job padne,
     dijagnosticiraj iz logova (gh run view --log-failed) i popravi
     pipeline (ne aplikaciju).
   - Kad je sve zeleno: git tag v1-ranjivo && git push --tags.
   - Uključi Dependabot alerts. NE uključuj CodeQL default setup.

4. Na kraju mi daj kratak izvještaj: šta je svaki alat našao (broj nalaza po
   alatu i ozbiljnosti iz SUMMARY.md), šta si promijenio i zašto, i link
   na uspješno pokretanje pipelinea.
```
