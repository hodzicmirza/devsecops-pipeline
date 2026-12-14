# Tema 4: DevSecOps - SAST i DAST u CI/CD pipelineu uz AI sanaciju ranjivosti

English version: [README.en.md](README.en.md)

Ovaj repozitorij ima dva dijela koji rade zajedno:

1. **DevSecOps pipeline kao višekratni paket** (`.github/workflows/devsecops-pipeline.yml`
   i folder `devsecops-pipeline/`). To je kompletan sigurnosni pipeline
   (testovi, Semgrep, CodeQL, Trivy, OWASP ZAP, sažetak i quality gate) napisan
   kao *reusable workflow*. Svaki GitHub repozitorij ga može uključiti sa
   petnaestak linija YAML-a.
2. **Demo aplikacija sa namjerno ubačenim ranjivostima** (`app/`, `tests/`).
   To je mala web prodavnica radne opreme (FastAPI + SQLite) na kojoj se
   pipeline isprobava i na kojoj se radi Faza 2 (AI sanacija).

Demo aplikacija koristi pipeline na potpuno isti način kao bilo koji drugi
repozitorij. Jedina razlika je što ga poziva lokalnom putanjom (`./`).

Repozitorij: `hodzicmirza/devsecops-pipeline` (ranije `devsecops-tema4`;
GitHub stare linkove automatski preusmjerava, ali u `uses:` linijama
koristite novo ime).

> Napomena: aplikacija je namjerno ranjiva. Pokreće se isključivo lokalno
> (port je vezan za `127.0.0.1`) ili unutar CI okruženja. Nikad je ne
> postavljajte na javni server.

---

## Sadržaj

1. [Struktura repozitorija](#1-struktura-repozitorija)
2. [Brzi start](#2-brzi-start)
3. [Kako pipeline radi: pregled](#3-kako-pipeline-radi-pregled)
4. [Svaki job detaljno](#4-svaki-job-detaljno)
5. [Quality gate](#5-quality-gate)
6. [Zaštita lanca snabdijevanja (supply chain)](#6-zaštita-lanca-snabdijevanja-supply-chain)
7. [Kako je pipeline napravljen kao paket](#7-kako-je-pipeline-napravljen-kao-paket)
8. [Korištenje pipelinea u drugom repozitoriju](#8-korištenje-pipelinea-u-drugom-repozitoriju)
9. [Održavanje](#9-održavanje)
10. [Lokalno skeniranje](#10-lokalno-skeniranje)
11. [Demo aplikacija i ubačene ranjivosti](#11-demo-aplikacija-i-ubačene-ranjivosti)
12. [Tok rada po fazama (Tema 4)](#12-tok-rada-po-fazama-tema-4)
13. [Podešavanja GitHub repozitorija](#13-podešavanja-github-repozitorija)
14. [Rezultati Faze 1](#14-rezultati-faze-1)
15. [Rješavanje problema](#15-rješavanje-problema)
16. [Podjela posla](#16-podjela-posla)

---

## 1. Struktura repozitorija

```
.github/
  workflows/
    devsecops-pipeline.yml   PAKET: reusable workflow (on: workflow_call), sva logika skeniranja
    security.yml             poziva paket za demo aplikaciju (samo konfiguracija, bez logike)
  dependabot.yml             automatski PR-ovi za nove verzije akcija i baznog Docker imagea
  actionlint.yaml            podešavanje lintera za workflow fajlove

devsecops-pipeline/          PAKET: pomoćni fajlovi koje pipeline koristi
  scripts/
    summarize.py             spaja izvještaje svih alata u jednu tabelu i primjenjuje quality gate
    wait-for-app.sh          čeka da aplikacija počne odgovarati prije DAST skena
    zap-scan.sh              pokreće jedan ZAP sken (baseline, full, api, api-auth, full-auth)
    zap-login.py             prijava prije autentificiranog ZAP skena i provjera da prijava radi
    scan-local.sh            isti skenovi kao u CI-u, ali lokalno (za bilo koji projekat)
  templates/
    security.yml             šablon koji se kopira u druge repozitorije

app/                         DEMO: ranjiva FastAPI aplikacija
  main.py                    rute (/search, /hello, /login, /orders, ...)
  db.py                      SQLite baza i seed korisnika
  requirements.txt           zavisnosti (namjerno stare: PyJWT 2.3.0, Jinja2 3.1.2)
tests/                       DEMO: testovi
  test_functional.py         13 testova "radi li aplikacija" (moraju proći)
  test_security.py           9 testova "je li aplikacija sigurna" (na ranjivoj verziji padaju)
  conftest.py                privremena baza i testni ključ za testove
.semgrep/custom-rules.yml    DEMO: vlastita Semgrep pravila za ovaj projekat
.zap/rules.tsv               DEMO: koja ZAP pravila ignorisati, a koja tretirati kao FAIL
Dockerfile                   DEMO: image aplikacije (koriste ga Trivy image sken i DAST)
docker-compose.yml           DEMO: lokalno pokretanje aplikacije
requirements-dev.txt         DEMO: zavisnosti za testove
docs/
  RANJIVOSTI.md              spisak ubačenih ranjivosti ("rješenje" za tim)
  AI-SANACIJA-PREDLOZAK.md   predložak za dokumentovanje Faze 2
  PROMPT-ZA-CLAUDE-CODE.md   uputstvo korišteno za postavljanje projekta
```

Sve označeno sa PAKET je generičko i ne zna ništa o demo aplikaciji. Sve
označeno sa DEMO je specifično za ovaj projekat. U drugom repozitoriju
DEMO dio zamjenjuje vaš vlastiti kod.

---

## 2. Brzi start

Potrebno: Docker, Python 3.12 ili noviji, opcionalno `gh` (GitHub CLI).

```bash
# Aplikacija u Dockeru -> http://localhost:8000 i http://localhost:8000/docs
docker compose up --build

# Testovi bez Dockera
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -m "not security"      # funkcionalni: svih 13 mora proći
pytest -m security            # sigurnosni: na ranjivoj verziji svih 9 pada (očekivano)

# Kompletan sken kao u pipelineu (treba samo Docker)
bash devsecops-pipeline/scripts/scan-local.sh            # sve
bash devsecops-pipeline/scripts/scan-local.sh dast       # samo jedan korak
cat reports/SUMMARY.md
```

Test korisnici: `alice / alice123`, `bob / bob123`.

---

## 3. Kako pipeline radi: pregled

### 3.1 Četiri načina gledanja na sigurnost

Nijedan alat ne vidi sve. Zato pipeline kombinuje četiri pristupa:

| Pristup | Alat | Šta analizira | Šta može naći | Šta ne može naći |
|---|---|---|---|---|
| **SAST** (Static Application Security Testing) | Semgrep, CodeQL | izvorni kod, bez pokretanja | SQL injection, XSS, ključeve u kodu, slabe hash funkcije | ranjivosti u bibliotekama, pogrešnu konfiguraciju servera u radu |
| **SCA** (Software Composition Analysis) | Trivy | biblioteke, Docker image, Dockerfile, tajne u fajlovima | poznate CVE-ove u zavisnostima, kontejner koji radi kao root | greške u vašem vlastitom kodu |
| **DAST** (Dynamic Application Security Testing) | OWASP ZAP | pokrenutu aplikaciju preko HTTP-a | ranjivosti koje se zaista mogu iskoristiti, nedostajuće HTTP headere | kod koji nijedan zahtjev ne dotakne |
| **Testovi** | pytest | konkretna očekivana ponašanja | sve što tim zna opisati testom, uključujući poslovnu logiku (IDOR) | ono na šta niko nije pomislio |

### 3.2 Tok jednog pokretanja

```
push / pull request / ručno pokretanje
              |
              v
  .github/workflows/security.yml      (pozivalac: "moja aplikacija je u app/, port 8000, ...")
              |
              |  uses: ./.github/workflows/devsecops-pipeline.yml
              v
  devsecops-pipeline.yml              (paket)
              |
   +----------+----------+----------+----------+
   |          |          |          |          |
 tests     semgrep    codeql      trivy       dast        <- paralelno, svaki na svojoj virtualnoj mašini
   |          |          |          |          |
   |     SARIF -> Security tab (Semgrep, CodeQL, Trivy)
   |          |          |          |          |
   +----------+----+-----+----------+----------+
                   | svaki job čuva izvještaje kao artifact (reports-*)
                   v
                summary
                   |  1. preuzme sve artifacte
                   |  2. summarize.py -> tabela (SUMMARY.md + stranica pokretanja)
                   |  3. quality gate: isključen = zeleno, uključen = pada na visok nalaz
                   v
          artifact security-reports-all (svi izvještaji na jednom mjestu, 90 dana)
```

Job `dast` je zapravo više jobova, po jedan za svaki ZAP sken iz inputa
`zap-scans`. U demo pozivaocu to su četiri paralelna joba: `DAST - OWASP ZAP
baseline`, `... full`, `... api` i `... api-auth`. Svaki ima svoju, svježu
instancu aplikacije (odjeljak 4.5).

### 3.3 Gdje se vide rezultati

| Mjesto | Šta je tamo |
|---|---|
| Stranica pokretanja (Actions -> run) | tabela iz `summarize.py`: broj nalaza po alatu i ozbiljnosti, pali testovi, status gatea |
| Security tab -> Code scanning | pojedinačni nalazi Semgrepa, CodeQL-a i Trivyja, sa linijom koda. CodeQL nalazi imaju dugme "Generate fix" (Copilot Autofix) |
| Artifact `security-reports-all` | svi izvještaji: SARIF, JSON, HTML (ZAP), JUnit XML, `SUMMARY.md` |
| Security tab -> Dependabot | drugi, nezavisni SCA izvor za poređenje sa Trivyjem |

---

## 4. Svaki job detaljno

### 4.1 `tests`: funkcionalni i sigurnosni testovi

**Šta radi.** Instalira zavisnosti i dva puta pokreće pytest:

1. `pytest -m "not security"`: funkcionalni (regresijski) testovi. Provjeravaju
   da aplikacija radi: prijava, pretraga, narudžbe. Ako ijedan padne, job
   pada, jer zakrpa koja pokvari funkcionalnost nije zakrpa.
2. `pytest -m security`: sigurnosni testovi. Svaki šalje napad (npr. `'` u
   pretragu, `<script>` u `/hello`, zahtjev za tuđu narudžbu) i očekuje
   sigurno ponašanje. Na ranjivoj verziji padaju, i to je dokaz da ranjivost
   postoji. Korak ima `continue-on-error: true`, pa job ostaje zelen, a broj
   palih testova ide u quality gate.

**Izlaz.** `junit-functional.xml`, `junit-security.xml` (standardni JUnit XML
format koji čita `summarize.py`).

**Zašto je važno.** Testovi su jedini način da se uhvati IDOR (V9): greška u
poslovnoj logici koju nijedan skener ne vidi.

**Inputi.** `run-tests`, `python-version`, `install-command`, `dependency-file`,
`functional-test-args`, `security-test-args`.

### 4.2 `semgrep`: SAST na osnovu obrazaca

**Šta radi.** Semgrep čita izvorni kod i traži obrasce, npr. "f-string koji
završava u `execute()`" ili "string literal kao drugi argument `jwt.encode()`".
Pokreće se iz Docker imagea, sa:

- registry paketima `p/owasp-top-ten`, `p/python`, `p/secrets` (stotine
  pravila koje održava zajednica);
- vlastitim pravilima iz `.semgrep/custom-rules.yml` (ako fajl postoji u
  repozitoriju pozivaoca). Za demo aplikaciju to su pravila za SQL iz
  f-stringa, JWT ključ u kodu, MD5 za lozinke, HTML iz f-stringa, CORS `*`,
  `debug=True`, stack trace prema korisniku i kolačić bez zaštitnih flagova.

`--metrics=off` isključuje slanje telemetrije Semgrepu. Kontejner radi pod
korisnikom runnera (`--user`), pa izvještaji nisu vlasništvo root korisnika.

**Izlaz.** `semgrep.sarif` (ide u Security tab i u sažetak), `semgrep.json`
(za ljude i za Fazu 2).

**Prednost i ograničenje.** Brz je (nekoliko sekundi) i lako se piše vlastito
pravilo. Ne prati tok podataka kroz više funkcija tako duboko kao CodeQL, pa
može dati lažno pozitivne ili propustiti složenije slučajeve.

**Inputi.** `run-semgrep`, `semgrep-configs`, `semgrep-custom-rules`,
`semgrep-targets`, `semgrep-image`.

### 4.3 `codeql`: SAST na osnovu toka podataka

**Šta radi.** CodeQL pretvara kod u bazu podataka i nad njom izvršava upite.
Ne traži samo obrazac, nego prati vrijednost od izvora (npr. query parametar
`q`) do opasnog mjesta (npr. `cursor.execute`). Paket upita
`security-extended` uključuje i upite srednje preciznosti. `build-mode: none`
znači da se Python analizira bez buildanja.

**Izlaz.** SARIF ide direktno u Security tab, a kopija u `reports/codeql/`
za sažetak.

**Copilot Autofix.** Na CodeQL alertima u Security tabu postoji dugme
"Generate fix". Za javne repozitorije je besplatno. To je drugi AI alat za
poređenje u Fazi 2.

**Važno.** U Settings -> Code security **ne uključujte** "CodeQL default
setup", jer se sudara sa ovim jobom (ovo je "advanced setup").

**Inputi.** `codeql-languages` (prazno = job se preskače), `codeql-queries`.

### 4.4 `trivy`: SCA (zavisnosti, tajne, Dockerfile, image)

**Šta radi.** Dva skena:

1. **Trivy fs** skenira fajlove repozitorija sa tri skenera:
   - `vuln`: poredi `requirements.txt` (i druge manifest fajlove) sa bazom
     poznatih ranjivosti (CVE, GHSA);
   - `secret`: traži ključeve, tokene i lozinke u fajlovima;
   - `misconfig`: provjerava Dockerfile (npr. kontejner bez `USER` radi kao root).
2. **Trivy image** build-uje Docker image aplikacije i skenira sve pakete u
   njemu: Python biblioteke, ali i sistemske (Debian) pakete baznog imagea.
   `--ignore-unfixed` prikazuje samo ranjivosti za koje postoji zakrpa.

Svaki sken se izvršava jednom, u JSON formatu, a SARIF se dobija konverzijom
(`trivy convert`). JSON je potpuniji izvještaj za čitanje, a SARIF ide u
Security tab i u sažetak.

**Zašto image kao `.tar`.** Image se izveze sa `docker save` i Trivy ga čita
kao fajl. Alternativa bi bila dati Trivy kontejneru pristup Docker socketu, a
pristup socketu je pristup cijelom hostu. Ako je alat kompromitovan (vidi
odjeljak 6), to je katastrofa.

**Izlaz.** `trivy-fs.json/.sarif`, `trivy-image.json/.sarif`.

**Inputi.** `run-trivy`, `dockerfile`, `docker-context`, `trivy-image`.
Ako repozitorij nema Dockerfile, image sken se preskače, a fs sken se izvršava.

### 4.5 `dast`: OWASP ZAP protiv pokrenute aplikacije

**Šta radi.** Input `zap-scans` je lista ZAP skenova. Svaki sken je zaseban
job (GitHub Actions `matrix`), pa skenovi rade paralelno i svaki ima svoju,
svježu instancu aplikacije. To je bitno jer aktivni sken upisuje podatke u
bazu (npr. komentare sa XSS payloadima), a to ne smije uticati na drugi sken.

| Sken | ZAP skripta | Prijava | Šta radi |
|---|---|---|---|
| `baseline` | `zap-baseline.py` | ne | spider + pasivna analiza odgovora, bez napada. Nalazi: nedostaje CSP, anti-clickjacking header, kolačić bez flagova |
| `full` | `zap-full-scan.py` | ne | spider (prati linkove od početne stranice) + aktivni napadi na sve što pronađe. Pokriva HTML dio aplikacije |
| `api` | `zap-api-scan.py` | ne | čita OpenAPI specifikaciju, pa zna sve endpointe i parametre, i napada svaki: SQL injection, XSS, path traversal i drugi. Primjer: `/search?q='` vraća 500 |
| `api-auth` | `zap-api-scan.py` | da | isto kao `api`, ali svaki zahtjev nosi token prijavljenog korisnika, pa ZAP prolazi iza `401` i napada zaštićene endpointe |
| `full-auth` | `zap-full-scan.py` | da | isto kao `full`, sa prijavljenim korisnikom (za aplikacije sa HTML stranicama iza prijave) |

Podrazumijevano je `["baseline","api"]`. Demo pozivalac koristi
`["baseline","full","api","api-auth"]`. `full-auth` u demo aplikaciji ne
donosi ništa novo, jer nijedna HTML stranica nije iza prijave.

**Koraci jednog DAST joba.**

1. Build-uje image iz Dockerfilea i pokreće aplikaciju u kontejneru, na
   portu vezanom samo za `127.0.0.1` runnera.
   Environment varijable aplikacije dolaze iz secreta `app-env` i
   proslijeđuju se kao `--env-file`, pa se nikad ne ispisuju u logu.
2. `wait-for-app.sh` čeka da `health-path` vrati HTTP 200 (najviše 90 s).
   Ako se kontejner ugasi, odmah ispisuje njegove logove.
3. `zap-scan.sh <sken>` pokreće ZAP. Isti skript koristi i lokalno
   skeniranje, pa su CI i lokalni sken identični. Aktivni skenovi su
   ograničeni na `zap-max-minutes` minuta (ZAP opcija
   `scanner.maxScanDurationInMins`).
4. Logovi aplikacije se čuvaju (`app-<sken>.log`), kontejner se gasi.

**Autentificirani sken (`api-auth`, `full-auth`) i provjera prijave.**
Bez prijave ZAP na zaštićenom endpointu dobija `401` i tu staje: sve iza
prijave ostaje netestirano. Zato `zap-scan.sh` prije ZAP-a poziva
`zap-login.py`, koji radi sljedeće:

1. **Prijava.** Šalje `POST zap-auth-login-path` sa podacima iz secreta
   `zap-auth-credentials` (JSON ili form, prema `zap-auth-login-format`).
   Za `zap-auth-type: bearer` iz JSON odgovora uzima polje
   `zap-auth-token-field` i pravi header `Authorization: Bearer <token>`.
   Za `cookie` uzima kolačiće iz `Set-Cookie` i pravi header `Cookie: ...`.
2. **Provjera prijave (prije skena).** Na `zap-auth-verify-path` šalje dva
   zahtjeva: bez prijave mora biti odbijen (401, 403 ili preusmjerenje na
   prijavu), a sa prijavom mora vratiti 2xx. Ako prijava ne daje pristup,
   job pada odmah. Bez ove provjere "autentificirani" sken sa pogrešnim
   tokenom bio bi obični anonimni sken pod pogrešnim imenom, i to bi se
   vidjelo tek iz izvještaja. Za demo aplikaciju: `/orders/1` bez tokena
   vraća 401, sa tokenom 200.
3. **Predaja ZAP-u.** Header se upisuje u privremeni fajl (prava `600`) kao
   `ZAP_AUTH_HEADER`, `ZAP_AUTH_HEADER_VALUE` i `ZAP_AUTH_HEADER_SITE`, i
   ZAP ga dobija kroz `docker run --env-file`. ZAP te varijable sam čita i
   dodaje header na svaki zahtjev, ali samo prema hostu aplikacije
   (`ZAP_AUTH_HEADER_SITE`), pa token ne odlazi na druge adrese koje se
   pojave u odgovorima. Token je u GitHub logu maskiran (`::add-mask::`) i
   ne pojavljuje se ni u komandnoj liniji ni u izvještajima.
4. **Provjera prijave (poslije skena).** Isti zahtjev se ponavlja sa istim
   tokenom. Ako više ne prolazi (token istekao, sken pogodio odjavu ili
   promjenu lozinke), ispisuje se upozorenje: dio skena je možda rađen bez
   prijave.

Kako se vidi da je ZAP zaista bio prijavljen: uporedite logove aplikacije.
U `app-api.log` (sken bez prijave) ZAP-ovi zahtjevi na `/orders/{id}`
dobijaju 401 (lokalno 7 puta). U `app-api-auth.log` nijedan ZAP-ov zahtjev
ne dobija 401: isti zahtjevi dobijaju 404 (narudžba sa tim brojem ne
postoji), a do te provjere aplikacija dolazi tek nakon što prihvati token.
Jedina dva odgovora 401 u tom logu su provjera prijave bez tokena, prije i
poslije skena.

U demo aplikaciji `api` i `api-auth` daju isti broj nalaza, jer jedini
zaštićeni endpoint (`/orders/{id}`) nema ranjivost koju ZAP može otkriti
napadom (njegova ranjivost je IDOR, vidi ispod). U aplikaciji sa više
zaštićenih endpointa razlika je velika: sve iza prijave inače ostaje
netestirano.

**Šta ni autentificirani sken ne hvata.** IDOR (V9): korisnik `alice` čita
narudžbu korisnika `bob`. ZAP je prijavljen kao jedan korisnik i ne zna čija
je koja narudžba, pa ne može zaključiti da odgovor ne bi smio biti 200. To
hvata samo test `test_idor_other_users_order_is_hidden`, koji koristi dva
korisnika. Ovo je dobar primjer granice automatskih alata.

**Pravila.** `.zap/rules.tsv` (ako postoji) kaže ZAP-u koja pravila
ignorisati (`IGNORE`), a koja tretirati kao `FAIL`.

**ZAP exit kodovi.** 0 = nema nalaza, 1 = ima FAIL nalaza, 2 = ima WARN
nalaza, 3 = greška u skenu. Kodovi 1 i 2 ne obaraju job, jer odluku o
nalazima donosi quality gate. Kod 3, neuspjela prijava ili provjera prijave
obaraju job, jer sken nije urađen kako treba.

**Izlaz.** Za svaki sken `zap-<sken>.html/.json/.md` i `app-<sken>.log`, u
artifactu `reports-dast-<sken>`. HTML izvještaji su najčitljiviji za
izvještaj na predmetu.

**Inputi.** `run-dast`, `app-port`, `health-path`, `openapi-path`,
`zap-scans`, `zap-max-minutes`, `zap-rules-file`, `zap-image`,
`zap-auth-login-path`, `zap-auth-login-format`, `zap-auth-type`,
`zap-auth-token-field`, `zap-auth-verify-path`; secreti `app-env` i
`zap-auth-credentials`.

### 4.6 `summary`: sažetak i quality gate

**Šta radi.** Čeka sve ostale jobove (`needs`, uz `if: always()`, pa se
izvršava i kad neki job padne), preuzme sve artifacte i pokrene
`summarize.py`.

`summarize.py` koristi samo standardnu Python biblioteku i svodi tri različita
formata na jednu skalu (visok / srednji / nizak):

| Format | Alati | Kako se određuje ozbiljnost |
|---|---|---|
| SARIF | Semgrep, CodeQL, Trivy | `security-severity` (CVSS broj): 7.0 i više = visok, 4.0 do 7.0 = srednji, ispod 4.0 = nizak. Bez broja se koristi SARIF `level`: error = visok, warning = srednji, note = nizak |
| ZAP JSON | svi ZAP skenovi (svaki je svoj red u tabeli) | `riskcode`: 3 = visok, 2 = srednji, 1 = nizak, 0 (info) se ne broji |
| JUnit XML | pytest | broj testova i broj palih testova |

Rezultat se upisuje u `reports/SUMMARY.md` i u `$GITHUB_STEP_SUMMARY`, pa se
tabela vidi direktno na stranici pokretanja.

Dodatno, ako je neki job pao ili otkazan, summary job pada sa porukom koja
upućuje na logove tog joba.

---

## 5. Quality gate

Gate je pravilo koje odlučuje da li build prolazi.

| Stanje | Kada | Ponašanje |
|---|---|---|
| **Isključen** (podrazumijevano) | Faza 1, ranjiva verzija | nalazi se bilježe, build ostaje zelen |
| **Uključen** | Faza 3, nakon zakrpa | build pada ako postoji makar jedan nalaz visokog rizika u bilo kom alatu, ako pada makar jedan sigurnosni test ili ako pada makar jedan funkcionalni test |

Uključivanje za demo aplikaciju:

- trajno: Settings -> Secrets and variables -> Actions -> **Variables** -> `SECURITY_GATE` = `true`;
- jednokratno: Actions -> Security pipeline -> Run workflow -> `enforce_gate`.

U drugom repozitoriju gate se uključuje inputom `enforce-gate: true`.

---

## 6. Zaštita lanca snabdijevanja (supply chain)

### 6.1 Zašto je ovo bitno: incident CVE-2026-33634

U martu 2026. napadači su prepisali gotovo sve verzijske tagove GitHub akcije
`aquasecurity/trivy-action` i kroz nju krali tajne iz CI pipelinea. Ko je
koristio `uses: aquasecurity/trivy-action@v0.x`, preko noći je izvršavao
maliciozni kod. Isti napad je pogodio i Docker imagee Trivyja 0.69.4, 0.69.5
i 0.69.6. To je primjer za kategoriju **OWASP A03:2025 Software Supply Chain
Failures**.

Pouka: tag (`v4`, `0.69.3`, `stable`) je samo pokazivač koji vlasnik, ili
napadač koji preuzme nalog, može prebaciti na drugi kod. Commit SHA i image
digest su otisak sadržaja i ne mogu se promijeniti.

### 6.2 Mjere u ovom pipelineu

| Mjera | Gdje | Šta sprječava |
|---|---|---|
| Alati se pokreću iz zvaničnih Docker imagea, a ne preko akcija trećih strana | `semgrep`, `trivy`, `dast` jobovi | napad poput onog na `trivy-action` |
| Imagei pinani na digest: `ime:tag@sha256:...` | inputi `*-image`, `scan-local.sh` | prepisan tag na Docker Hubu ili GHCR-u. Docker ignoriše tag i koristi digest |
| Trivy na 0.69.3, posljednjoj verziji prije kompromitacije (image napravljen 3. 3. 2026.) | input `trivy-image` | maliciozne verzije 0.69.4 do 0.69.6 |
| ZAP na tačnoj verziji 2.17.1 umjesto `stable` | input `zap-image` | nekontrolisane promjene alata između pokretanja |
| Jedine akcije su GitHubove službene, pinane na puni commit SHA (tag u komentaru) | sve `uses:` linije | prepisan tag akcije |
| Trivy čita image iz `.tar` fajla, bez Docker socketa | `trivy` job | kompromitovan skener sa pristupom cijelom hostu |
| `persist-credentials: false` na svakom checkoutu | svi jobovi | da GitHub token ostane upisan u `.git/config` dostupan alatima koji se kasnije pokreću |
| Najmanje potrebne dozvole: `contents: read`, a `security-events: write` samo za jobove koji šalju SARIF | `permissions:` | zloupotrebu tokena |
| download-artifact v8 provjerava hash svakog artifacta | `summary` job | podmetnut izvještaj između jobova |
| Tajne aplikacije idu kroz `--env-file` van radnog foldera | `dast` job | curenje tajni u log ili u artifact |
| Token za ZAP prijavu: maskiran u logu, ZAP ga dobija kroz `--env-file`, a header se šalje samo hostu aplikacije (`ZAP_AUTH_HEADER_SITE`) | `zap-scan.sh`, `zap-login.py` | curenje tokena u log, izvještaj ili prema trećem hostu na koji aplikacija upućuje |
| Skripte pipelinea se preuzimaju tačno sa commita sa kojeg je workflow učitan | `summary`, `dast` | da workflow jedne verzije pokrene skripte druge verzije |
| Dependabot otvara PR za nove verzije akcija i baznog imagea | `.github/dependabot.yml` | zastarjele pinove sa poznatim ranjivostima |

### 6.3 Trenutne verzije

| Komponenta | Verzija | Pin |
|---|---|---|
| actions/checkout | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| actions/setup-python | v7.1.0 | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` |
| actions/upload-artifact | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| actions/download-artifact | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` |
| github/codeql-action (init, analyze, upload-sarif) | v4.39.6 | `819595899d1cfe1cc8699600736abce75d59edb3` |
| Semgrep | 1.189.0 | `sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40` |
| Trivy | 0.69.3 | `sha256:bcc376de8d77cfe086a917230e818dc9f8528e3c852f7b1aff648949b6258d1c` |
| OWASP ZAP | 2.17.1 | `sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` |

Svi SHA-ovi akcija su provjereni iz dva izvora (`gh api` i `git ls-remote`).
Digesti su uzeti sa `docker inspect --format '{{index .RepoDigests 0}}'`.

---

## 7. Kako je pipeline napravljen kao paket

### 7.1 Reusable workflow

GitHub Actions ima dva načina pakovanja: *akcije* (jedan korak) i
*reusable workflow* (cijeli niz jobova). Pipeline ima šest paralelnih jobova
na različitim mašinama, pa je reusable workflow pravi izbor.

Fajl `devsecops-pipeline.yml` počinje sa:

```yaml
on:
  workflow_call:
    inputs:   { ... }   # sve što se razlikuje između projekata
    secrets:  { app-env }
```

Sve što zavisi od projekta (verzija Pythona, putanje, port, Semgrep pravila,
CodeQL jezici) je input sa razumnom podrazumijevanom vrijednošću. Unutar
workflowa nema ničeg specifičnog za demo aplikaciju.

### 7.2 Kako pipeline dolazi do svojih skripti

Problem: kada repozitorij B pozove workflow iz repozitorija A, korak
`actions/checkout` preuzima repozitorij **B** (pozivaoca), a ne A. Skripte
`summarize.py`, `wait-for-app.sh`, `zap-scan.sh` i `zap-login.py` su u A.

Rješenje: jobovi `dast` i `summary` preuzimaju repozitorij pipelinea drugi
put, u folder `.devsecops/`:

```yaml
- uses: actions/checkout@<sha>
  with:
    repository: ${{ job.workflow_repository }}   # repo u kojem je ovaj workflow fajl
    ref: ${{ job.workflow_sha }}                 # tačan commit sa kojeg je učitan
    path: .devsecops
    sparse-checkout: devsecops-pipeline/scripts  # samo skripte, ne cijeli repo
```

`job.workflow_repository` i `job.workflow_sha` opisuju fajl koji definiše
trenutni job, a to je reusable workflow, ne pozivalac. Skripte su zato uvijek
iste verzije kao workflow. Ako je pozivalac pinao `@abc123`, dobija i skripte
sa `abc123`. Korak prije checkouta ispisuje te vrijednosti i pada sa jasnom
porukom ako nisu dostupne (npr. na GitHub Enterprise Serveru).

### 7.3 Pozivalac u ovom repozitoriju

`.github/workflows/security.yml` je cijeli "integracijski" kod demo aplikacije:

```yaml
jobs:
  devsecops:
    uses: ./.github/workflows/devsecops-pipeline.yml
    with:
      semgrep-targets: "app/"
      app-port: 8000
      health-path: /health
      openapi-path: /openapi.json
      zap-scans: '["baseline","full","api","api-auth"]'
      zap-auth-login-path: /login
      zap-auth-type: bearer
      zap-auth-token-field: access_token
      zap-auth-verify-path: /orders/1
      enforce-gate: ${{ inputs.enforce_gate || vars.SECURITY_GATE == 'true' }}
    secrets:
      app-env: JWT_SECRET=${{ secrets.JWT_SECRET || 'ci-only-test-secret' }}
      zap-auth-credentials: ${{ secrets.ZAP_AUTH_CREDENTIALS || '{"username":"alice","password":"alice123"}' }}
```

`alice` / `alice123` je testni nalog iz seed podataka demo aplikacije
(`app/db.py`), pa ga nije potrebno skrivati. Ako se postavi repo secret
`ZAP_AUTH_CREDENTIALS`, koristi se on. U pravom projektu podaci za prijavu
uvijek idu kroz secret, i to za poseban testni nalog, nikad za pravog korisnika.

Putanja `./` znači "isti repozitorij, isti commit". Svaka izmjena pipelinea
se zato testira na demo aplikaciji u istom pull requestu.

---

## 8. Korištenje pipelinea u drugom repozitoriju

### 8.1 Koraci

1. Kopirajte `devsecops-pipeline/templates/security.yml` u
   `<vaš-repo>/.github/workflows/security.yml`.
2. Zamijenite `<commit-sha>` punim SHA commita ovog repozitorija:
   ```bash
   gh api repos/hodzicmirza/devsecops-pipeline/commits/main --jq .sha
   ```
   Ne koristite `@main`: grana se mijenja, SHA ne (odjeljak 6).
3. Prilagodite `with:` vašem projektu (tabela ispod).
4. Ako vaš repozitorij nije javan: Settings -> Actions -> General -> Access
   mora dozvoliti pristup ovom repozitoriju, ili ovaj repozitorij mora biti javan.
5. Push. Na Actions tabu se pojavljuje "Security pipeline".

### 8.2 Minimalan primjer

```yaml
name: Security pipeline
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  devsecops:
    uses: hodzicmirza/devsecops-pipeline/.github/workflows/devsecops-pipeline.yml@<commit-sha>
    with:
      install-command: "pip install -r requirements.txt"
      dependency-file: "requirements.txt"
      functional-test-args: ""
      security-test-args: ""
      openapi-path: ""
      zap-scans: '["baseline","full"]'   # bez OpenAPI-ja nema api skena
```

Pozivalac mora dati `security-events: write`, jer pozvani workflow ne može
dobiti više prava nego što mu pozivalac da.

### 8.3 Svi inputi

| Input | Tip | Podrazumijevano | Opis |
|---|---|---|---|
| `run-tests` | boolean | `true` | pokrenuti `tests` job |
| `python-version` | string | `3.12` | verzija Pythona za testove i sažetak |
| `install-command` | string | `pip install -r requirements-dev.txt` | instalacija zavisnosti za testove |
| `dependency-file` | string | `requirements-dev.txt` | fajl po kojem se kešira pip |
| `functional-test-args` | string | `-m "not security"` | pytest argumenti za testove koji moraju proći |
| `security-test-args` | string | `-m security` | pytest argumenti za sigurnosne testove; prazno = preskoči |
| `run-semgrep` | boolean | `true` | pokrenuti Semgrep |
| `semgrep-configs` | string | `p/owasp-top-ten p/python p/secrets` | registry paketi ili putanje, razdvojeni razmakom |
| `semgrep-custom-rules` | string | `.semgrep/custom-rules.yml` | vlastita pravila; koriste se ako fajl postoji |
| `semgrep-targets` | string | `.` | šta Semgrep skenira |
| `codeql-languages` | string | `python` | npr. `python,javascript-typescript`; prazno = preskoči CodeQL |
| `codeql-queries` | string | `security-extended` | ili `security-and-quality` |
| `run-trivy` | boolean | `true` | pokrenuti Trivy fs i image |
| `dockerfile` | string | `Dockerfile` | za Trivy image i DAST |
| `docker-context` | string | `.` | build context |
| `run-dast` | boolean | `true` | pokrenuti ZAP |
| `app-port` | number | `8000` | port aplikacije u kontejneru |
| `health-path` | string | `/health` | putanja koja vraća 200 kad je aplikacija spremna |
| `openapi-path` | string | `/openapi.json` | OpenAPI specifikacija; treba za `api` i `api-auth` |
| `zap-scans` | string (JSON lista) | `["baseline","api"]` | koji ZAP skenovi se pokreću, svaki u svom jobu: `baseline`, `full`, `api`, `api-auth`, `full-auth` |
| `zap-max-minutes` | number | `10` | najduže trajanje aktivnog dijela jednog skena |
| `zap-rules-file` | string | `.zap/rules.tsv` | ZAP pravila; koriste se ako fajl postoji |
| `zap-auth-login-path` | string | `/login` | putanja na koju se šalje POST za prijavu |
| `zap-auth-login-format` | string | `json` | `json` ili `form` (kako se šalju podaci za prijavu) |
| `zap-auth-type` | string | `bearer` | `bearer` (token iz JSON odgovora ide u `Authorization`) ili `cookie` (kolačići iz `Set-Cookie`) |
| `zap-auth-token-field` | string | `access_token` | polje sa tokenom u JSON odgovoru; tačka za ugniježđeno (`data.token`) |
| `zap-auth-verify-path` | string | prazno | zaštićena putanja: bez prijave mora biti odbijena, sa prijavom 2xx. Toplo preporučeno |
| `enforce-gate` | boolean | `false` | uključiti quality gate |
| `semgrep-image` | string | pinan digest | verzija Semgrepa |
| `trivy-image` | string | pinan digest | verzija Trivyja |
| `zap-image` | string | pinan digest | verzija ZAP-a |

| Secret | Opis |
|---|---|
| `app-env` | environment varijable aplikacije u DAST jobu, jedna po liniji (`KLJUC=vrijednost`) |
| `zap-auth-credentials` | podaci za prijavu testnog korisnika kao JSON objekat, npr. `{"username":"tester","password":"..."}`; obavezno za `api-auth` i `full-auth` |

### 8.4 Projekti koji nisu u Pythonu

Semgrep, CodeQL, Trivy i ZAP rade za većinu jezika. Za Node.js projekat, na
primjer: `run-tests: false` (ili vlastiti test job u vašem workflowu),
`semgrep-configs: "p/owasp-top-ten p/javascript p/secrets"`,
`codeql-languages: javascript-typescript`. Trivy i ZAP ne zahtijevaju
nikakvu promjenu dok god postoji Dockerfile.

---

## 9. Održavanje

### 9.1 Ažuriranje pipelinea u drugim repozitorijima

Nova verzija pipelinea je novi commit u ovom repozitoriju. Drugi repozitoriji
je dobijaju tek kada promijene SHA u `uses:` liniji. Nadogradnja je tako
uvijek svjesna odluka koja prolazi kroz pull request i pipeline.

### 9.2 Akcije i bazni image (automatski)

`.github/dependabot.yml` jednom sedmično provjerava nove verzije GitHub
akcija i baznog imagea u `Dockerfile` (`python:3.12-slim`) i otvara pull
request sa novim SHA ili digestom. Dependabot razumije format
`@<sha> # vX.Y.Z` i ažurira i komentar.

`pip` namjerno nije uključen: `app/requirements.txt` sadrži ranjive verzije
koje su dio zadatka i krpe se ručno u Fazi 2. Dependabot **alerts** za njih
i dalje rade.

### 9.3 Imagei alata (ručno)

Imagee Semgrepa, Trivyja i ZAP-a Dependabot ne vidi, jer su upisani kao tekst
inputa. Ažuriranje:

```bash
docker pull semgrep/semgrep:<nova-verzija>
docker inspect --format '{{index .RepoDigests 0}}' semgrep/semgrep:<nova-verzija>
```

Dobijeni digest upišite u `devsecops-pipeline.yml` (default inputa) i u
`devsecops-pipeline/scripts/scan-local.sh`. Za Trivy prvo provjerite da je
Aqua Security tu verziju zvanično označila sigurnom.

### 9.4 Provjera workflowa

```bash
go install github.com/rhysd/actionlint/cmd/actionlint@latest
~/go/bin/actionlint
```

`.github/actionlint.yaml` ignoriše jednu poruku: actionlint v1.7.12 još ne
poznaje `job.workflow_repository` i `job.workflow_sha`.

---

## 10. Lokalno skeniranje

`devsecops-pipeline/scripts/scan-local.sh` pokreće iste alate, sa istim
pinanim imageima, lokalno. Korisno je za provjeru zakrpe prije pusha.

```bash
bash devsecops-pipeline/scripts/scan-local.sh            # tests, semgrep, trivy, dast, summary
bash devsecops-pipeline/scripts/scan-local.sh trivy      # samo jedan korak
```

Skripta skenira projekat u trenutnom folderu, pa radi i za druge repozitorije:

```bash
cd ~/drugi-projekat
SEMGREP_CONFIGS="p/owasp-top-ten p/javascript" OPENAPI_PATH="" APP_PORT=3000 \
  bash ~/devsecops-pipeline/devsecops-pipeline/scripts/scan-local.sh
```

Podesive varijable su opisane na vrhu skripte (`SEMGREP_CONFIGS`,
`SEMGREP_TARGETS`, `DOCKERFILE`, `APP_PORT`, `HEALTH_PATH`, `OPENAPI_PATH`,
`ZAP_SCANS`, `ZAP_MAX_MINUTES`, `ZAP_RULES`, `ZAP_AUTH_*`, `APP_ENV_FILE`,
`SECURITY_GATE`).

Lokalno se podrazumijevano pokreću ZAP skenovi `baseline full api api-auth`,
jedan za drugim, svaki sa svježim kontejnerom. `api-auth` se preskače ako
podaci za prijavu nisu zadani. Za demo aplikaciju:

```bash
ZAP_AUTH_CREDENTIALS='{"username":"alice","password":"alice123"}' \
  bash devsecops-pipeline/scripts/scan-local.sh dast
```

Samo jedan sken, kraće:

```bash
ZAP_SCANS="api-auth" ZAP_MAX_MINUTES=5 \
  ZAP_AUTH_CREDENTIALS='{"username":"alice","password":"alice123"}' \
  bash devsecops-pipeline/scripts/scan-local.sh dast
```

Razlike u odnosu na CI:

- CodeQL se ne pokreće lokalno (zahtijeva CodeQL CLI i GitHub licencu za
  privatne repozitorije); njegove rezultate vidite samo u CI-u.
- Trivy keš (baza ranjivosti) je u Docker volumeu `trivy-cache`; baza se preuzima samo prvi put.
- Na Docker Desktopu (macOS/Windows) ZAP gađa `host.docker.internal`, jer
  `--network host` tamo ne radi isto kao na Linuxu.

---

## 11. Demo aplikacija i ubačene ranjivosti

Aplikacija je prodavnica radne opreme sa prijavom (JWT), pretragom
proizvoda, narudžbama i jednostavnom HTML stranicom. U nju je ubačeno 12
ranjivosti iz različitih OWASP 2025 kategorija:

| Kategorija OWASP 2025 | Primjeri u aplikaciji |
|---|---|
| A01 Broken Access Control | IDOR na narudžbama |
| A02 Security Misconfiguration | debug uključen, CORS `*` sa credentials, nema security headera, kolačić bez flagova, kontejner radi kao root |
| A03 Software Supply Chain Failures | PyJWT 2.3.0, Jinja2 3.1.2 sa poznatim CVE-ovima |
| A04 Cryptographic Failures | JWT ključ u kodu, MD5 za lozinke |
| A05 Injection | SQL injection, reflektovani XSS |
| A10 Mishandling of Exceptional Conditions | stack trace vraćen korisniku |

Detaljan spisak (lokacija, CWE, koji alat šta treba uhvatiti, koji test to
dokazuje) je u `docs/RANJIVOSTI.md`. Kada ranjivi kod dajete AI-u u Fazi 2,
dajte mu samo isječak koda i nalaz iz izvještaja, a nikad taj fajl.

Pravila za izmjene: ranjivosti u `app/` i testovi u `tests/test_security.py`
se ne mijenjaju van Faze 2. Sanacija se radi ručno, uz AI, i dokumentuje.

---

## 12. Tok rada po fazama (Tema 4)

### Faza 1: skeniranje ranjive verzije

1. Javni GitHub repozitorij (CodeQL, Security tab i Copilot Autofix su
   besplatni samo za javne repozitorije).
2. Push na `main`. Svi jobovi moraju biti zeleni, a gate isključen.
3. `git tag v1-ranjivo && git push --tags`
4. Preuzmite artifact `security-reports-all`. To su izvještaji "prije".

### Faza 2: AI sanacija

Za svaku ranjivost posebna grana i pull request:

```bash
git checkout -b fix/sqli
# AI prompt -> primjena zakrpe -> lokalno: pytest i scan-local.sh
git commit -am "fix: SQL injection u /search (AI zakrpa + ručne korekcije)"
git push -u origin fix/sqli   # otvorite PR; pipeline se pokreće na PR-u
```

Na PR-u pipeline pokazuje da li je nalaz nestao i da li funkcionalni testovi
i dalje prolaze. Sve dokumentujte po `docs/AI-SANACIJA-PREDLOZAK.md`.

API ključ AI servisa, ako ga koristite u skriptama, ide u GitHub Secrets ili
lokalni `.env` (već je u `.gitignore`), nikad u kod. U suprotnom ga
Semgrep (`p/secrets`) i Trivy (`secret` skener) odmah prijavljuju.

### Faza 3: verifikacija

1. Spojite sve PR-ove u `main`.
2. Uključite gate (`SECURITY_GATE` = `true`, odjeljak 5).
3. Pipeline mora biti zelen sa uključenim gateom: nema nalaza visokog rizika,
   svi funkcionalni i sigurnosni testovi prolaze.
4. `git tag v2-zakrpljeno && git push --tags` i preuzmite izvještaje "poslije".

---

## 13. Podešavanja GitHub repozitorija

| Gdje | Šta | Zašto |
|---|---|---|
| Settings -> Code security | uključiti **Dependabot alerts** | drugi SCA izvor za poređenje sa Trivyjem |
| Settings -> Code security | **ne** uključivati CodeQL default setup | sudara se sa `codeql` jobom |
| Settings -> Secrets and variables -> Actions -> Secrets | opcionalno `JWT_SECRET` | nakon zakrpe V2; bez njega CI koristi testnu vrijednost |
| Settings -> Secrets and variables -> Actions -> Variables | `SECURITY_GATE` = `true` u Fazi 3 | uključuje quality gate |
| Settings -> Branches | zaštita `main` sa obaveznim checkovima `devsecops / Funkcionalni i sigurnosni testovi` i `devsecops / Sazetak i quality gate` | PR se ne može spojiti ako pipeline ne prođe |

---

## 14. Rezultati Faze 1

Pokretanje na ranjivoj verziji (gate isključen):

| Alat | Visok | Srednji | Nizak | Ukupno |
|---|---:|---:|---:|---:|
| CodeQL | 4 | 1 | 0 | 5 |
| Semgrep | 5 | 8 | 0 | 13 |
| Trivy fs (zavisnosti, tajne, Dockerfile) | 9 | 9 | 1 | 19 |
| Trivy image | 18 | 41 | 23 | 82 |
| ZAP API scan (aktivni) | 3 | 3 | 10 | 16 |
| ZAP API scan sa prijavom (aktivni) | 3 | 3 | 10 | 16 |
| ZAP Baseline (pasivni) | 0 | 3 | 7 | 10 |
| ZAP Full scan (aktivni, spider) | 5 | 4 | 7 | 16 |
| **Ukupno** | **47** | **72** | **58** | **177** |

Testovi: funkcionalni 13 od 13 prolaze, sigurnosni 9 od 9 padaju.

Šta je koji alat uhvatio:

- **Semgrep:** SQL injection, JWT ključ u kodu, XSS, MD5, `debug=True`, CORS
  `*`, stack trace prema korisniku, kolačić bez flagova.
- **CodeQL:** SQL injection, XSS, MD5, Jinja2 bez autoescape, stack trace.
  JWT ključ u kodu nije uhvatio (dobar primjer za poređenje alata).
- **Trivy:** PyJWT 2.3.0 (CVE-2022-29217 i drugi, jedan CRITICAL), Jinja2
  3.1.2 (5 CVE-ova), Dockerfile bez `USER`, JWT tokeni u kodu. Image sken
  dodatno nalazi ranjive sistemske pakete baznog imagea.
- **ZAP:** potvrđeni SQL injection i reflektovani XSS (aktivni `api` i
  `full` sken; `full` ih nalazi i preko spidera, bez OpenAPI-ja),
  nedostajući CSP i anti-clickjacking headeri, greška 500 na `/products/10`.
- **Nijedan alat:** IDOR (V9). Hvata ga samo test
  `test_idor_other_users_order_is_hidden`.

---

## 15. Rješavanje problema

| Problem | Uzrok i rješenje |
|---|---|
| `summary` job javlja da `job.workflow_repository` nije dostupan | GitHub Enterprise Server još nema ta svojstva. Na github.com rade. |
| CodeQL job pada sa porukom o konfiguraciji | uključen je "CodeQL default setup"; isključite ga u Settings -> Code security |
| DAST: "Kontejner se ugasio prije nego što je aplikacija proradila" | aplikacija se ne pokreće; log je ispisan odmah ispod poruke (najčešće nedostaje varijabla u `app-env`) |
| DAST: timeout nakon 90 s | pogrešan `app-port` ili `health-path` |
| ZAP job pada sa exit code 3 | ZAP nije uspio skenirati (npr. `openapi-path` ne vraća validan OpenAPI) |
| `sken 'api' trazi openapi-path` | u `zap-scans` je `api` ili `api-auth`, a `openapi-path` je prazan. Uklonite te skenove ili zadajte putanju |
| `ZAP_AUTH_CREDENTIALS nije postavljen` | u `zap-scans` je `*-auth` sken, a secret `zap-auth-credentials` nije proslijeđen |
| `POST /login je vratio HTTP 401` | pogrešno korisničko ime ili lozinka u `zap-auth-credentials`, ili pogrešan `zap-auth-login-format` |
| `U odgovoru ... nema polja 'access_token'` | aplikacija vraća token pod drugim imenom; podesite `zap-auth-token-field` |
| `... sa prijavom vraca HTTP 401, a ocekuje se 2xx` | prijava prolazi, ali token ne daje pristup; najčešće pogrešan `zap-auth-type` ili aplikacija traži drugi header |
| Upozorenje `... je dostupan i BEZ prijave` | `zap-auth-verify-path` nije zaštićena putanja, pa ne dokazuje ništa; izaberite putanju koja bez prijave vraća 401/403 |
| Upozorenje nakon skena `Sesija je vjerovatno istekla` | token je istekao ili je aktivni sken pogodio odjavu; dio skena je možda rađen bez prijave. Povećajte trajanje tokena za testni nalog ili smanjite `zap-max-minutes` |
| Lokalno: ZAP ne može doći do aplikacije na macOS/Windows | Docker Desktop; skripta tada sama koristi `host.docker.internal` |
| Lokalno: stari izvještaji pripadaju root korisniku | nastali su sa starijom verzijom skripte; obrišite `reports/` (`rm -rf reports`) |
| Upozorenje "Process completed with exit code 1" u `tests` jobu | očekivano: to su sigurnosni testovi koji namjerno padaju na ranjivoj verziji |
| `context not found` ili `no builder "." found` u Docker koraku | env varijabla se zove `DOCKER_CONTEXT` (ili drugo ime koje Docker CLI čita). U pipelineu se zato koristi `BUILD_CONTEXT` |
| Drugi repozitorij: "workflow was not found" | pogrešan SHA ili privatni repozitorij bez dozvole pristupa (odjeljak 8.1) |

---

## 16. Podjela posla

| Član | Glavni zadatak | AI sanacija |
|---|---|---|
| 1 | Aplikacija, Docker, testovi | V1 SQL injection |
| 2 | Pipeline, Semgrep, CodeQL | V2 Hardcoded secret |
| 3 | Trivy, ZAP, summary | V10 Ranjiva biblioteka |
| 4 | Izvještaj, tabele, prezentacija | V4 do V6 Konfiguracija |
