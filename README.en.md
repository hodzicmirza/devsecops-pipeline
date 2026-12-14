# DevSecOps Pipeline: SAST and DAST in CI/CD with AI-assisted vulnerability remediation

Bosnian version: [README.md](README.md)

This repository has two parts that work together:

1. **A DevSecOps pipeline packaged for reuse** (`.github/workflows/devsecops-pipeline.yml`
   and the `devsecops-pipeline/` folder). It is a complete security pipeline
   (tests, Semgrep, CodeQL, Trivy, OWASP ZAP, summary and quality gate)
   written as a *reusable workflow*. Any GitHub repository can include it
   with about fifteen lines of YAML.
2. **A demo application with deliberately planted vulnerabilities** (`app/`,
   `tests/`). It is a small online shop for work equipment (FastAPI + SQLite)
   used to exercise the pipeline and to carry out Phase 2 (AI remediation).
   The project was built as Topic 4 of a DevSecOps course at the Faculty of
   Electrical Engineering, University of Sarajevo.

The demo application uses the pipeline exactly the way any other repository
would. The only difference is that it calls it by a local path (`./`).

Repository: `hodzicmirza/devsecops-pipeline` (formerly `devsecops-tema4`;
GitHub redirects old links automatically, but use the new name in `uses:`
lines).

> Note: the application is intentionally vulnerable. Run it only locally
> (the port is bound to `127.0.0.1`) or inside CI. Never deploy it to a
> public server.

Some names stay in Bosnian because they appear that way in the workflow and
in the reports: job names (for example "Funkcionalni i sigurnosni testovi" =
"Functional and security tests", "Sazetak i quality gate" = "Summary and
quality gate"), the columns of `SUMMARY.md` ("Visok / Srednji / Nizak" =
"High / Medium / Low") and the documents in `docs/`.

---

## Contents

1. [Repository layout](#1-repository-layout)
2. [Quick start](#2-quick-start)
3. [How the pipeline works: overview](#3-how-the-pipeline-works-overview)
4. [Each job in detail](#4-each-job-in-detail)
5. [Quality gate](#5-quality-gate)
6. [Supply chain protection](#6-supply-chain-protection)
7. [How the pipeline is packaged](#7-how-the-pipeline-is-packaged)
8. [Using the pipeline in another repository](#8-using-the-pipeline-in-another-repository)
9. [Maintenance](#9-maintenance)
10. [Local scanning](#10-local-scanning)
11. [Demo application and planted vulnerabilities](#11-demo-application-and-planted-vulnerabilities)
12. [Workflow by phase (Topic 4)](#12-workflow-by-phase-topic-4)
13. [GitHub repository settings](#13-github-repository-settings)
14. [Phase 1 results](#14-phase-1-results)
15. [Troubleshooting](#15-troubleshooting)
16. [Division of work](#16-division-of-work)

---

## 1. Repository layout

```
.github/
  workflows/
    devsecops-pipeline.yml   PACKAGE: reusable workflow (on: workflow_call), all scanning logic
    security.yml             calls the package for the demo app (configuration only, no logic)
  dependabot.yml             automatic PRs for new versions of actions and the base Docker image
  actionlint.yaml            linter settings for workflow files

devsecops-pipeline/          PACKAGE: helper files used by the pipeline
  scripts/
    summarize.py             merges all tool reports into one table and applies the quality gate
    wait-for-app.sh          waits until the application responds before the DAST scan
    zap-scan.sh              runs one ZAP scan (baseline, full, api, api-auth, full-auth)
    zap-login.py             logs in before an authenticated ZAP scan and checks that the login works
    scan-local.sh            the same scans as in CI, run locally (for any project)
  templates/
    security.yml             template to copy into other repositories

app/                         DEMO: vulnerable FastAPI application
  main.py                    routes (/search, /hello, /login, /orders, ...)
  db.py                      SQLite database and seed users
  requirements.txt           dependencies (deliberately old: PyJWT 2.3.0, Jinja2 3.1.2)
tests/                       DEMO: tests
  test_functional.py         13 "does the app work" tests (must pass)
  test_security.py           9 "is the app secure" tests (fail on the vulnerable version)
  conftest.py                temporary database and test key for the tests
.semgrep/custom-rules.yml    DEMO: custom Semgrep rules for this project
.zap/rules.tsv               DEMO: which ZAP rules to ignore and which to treat as FAIL
Dockerfile                   DEMO: application image (used by the Trivy image scan and DAST)
docker-compose.yml           DEMO: run the application locally
requirements-dev.txt         DEMO: test dependencies
docs/                        (in Bosnian)
  RANJIVOSTI.md              list of planted vulnerabilities (the "answer key" for the team)
  AI-SANACIJA-PREDLOZAK.md   template for documenting Phase 2
  PROMPT-ZA-CLAUDE-CODE.md   instructions used to set up the project
```

Everything marked PACKAGE is generic and knows nothing about the demo
application. Everything marked DEMO is specific to this project. In another
repository your own code takes the place of the DEMO part.

---

## 2. Quick start

Requirements: Docker, Python 3.12 or newer, optionally `gh` (GitHub CLI).

```bash
# Application in Docker -> http://localhost:8000 and http://localhost:8000/docs
docker compose up --build

# Tests without Docker
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -m "not security"      # functional: all 13 must pass
pytest -m security            # security: all 9 fail on the vulnerable version (expected)

# Full scan, same as the pipeline (only Docker needed)
bash devsecops-pipeline/scripts/scan-local.sh            # everything
bash devsecops-pipeline/scripts/scan-local.sh dast       # a single step
cat reports/SUMMARY.md
```

Test users: `alice / alice123`, `bob / bob123`.

---

## 3. How the pipeline works: overview

### 3.1 Four ways of looking at security

No single tool sees everything, so the pipeline combines four approaches:

| Approach | Tool | What it analyzes | What it can find | What it cannot find |
|---|---|---|---|---|
| **SAST** (Static Application Security Testing) | Semgrep, CodeQL | source code, without running it | SQL injection, XSS, keys in code, weak hash functions | vulnerabilities in libraries, server misconfiguration at runtime |
| **SCA** (Software Composition Analysis) | Trivy | libraries, Docker image, Dockerfile, secrets in files | known CVEs in dependencies, a container running as root | bugs in your own code |
| **DAST** (Dynamic Application Security Testing) | OWASP ZAP | the running application, over HTTP | vulnerabilities that are actually exploitable, missing HTTP headers | code that no request reaches |
| **Tests** | pytest | specific expected behaviors | anything the team can express as a test, including business logic (IDOR) | what nobody thought of |

### 3.2 One run, step by step

```
push / pull request / manual run
              |
              v
  .github/workflows/security.yml      (caller: "my app is in app/, port 8000, ...")
              |
              |  uses: ./.github/workflows/devsecops-pipeline.yml
              v
  devsecops-pipeline.yml              (package)
              |
   +----------+----------+----------+----------+
   |          |          |          |          |
 tests     semgrep    codeql      trivy       dast        <- in parallel, each on its own virtual machine
   |          |          |          |          |
   |     SARIF -> Security tab (Semgrep, CodeQL, Trivy)
   |          |          |          |          |
   +----------+----+-----+----------+----------+
                   | each job stores its reports as an artifact (reports-*)
                   v
                summary
                   |  1. downloads all artifacts
                   |  2. summarize.py -> table (SUMMARY.md + run page)
                   |  3. quality gate: off = green, on = fails on a high finding
                   v
          artifact security-reports-all (all reports in one place, 90 days)
```

The `dast` job is really several jobs, one for each ZAP scan in the
`zap-scans` input. In the demo caller these are four parallel jobs:
`DAST - OWASP ZAP baseline`, `... full`, `... api` and `... api-auth`. Each
gets its own fresh instance of the application (section 4.5).

### 3.3 Where the results appear

| Place | What is there |
|---|---|
| Run page (Actions -> run) | table from `summarize.py`: findings per tool and severity, failed tests, gate status |
| Security tab -> Code scanning | individual Semgrep, CodeQL and Trivy findings, with the line of code. CodeQL findings have a "Generate fix" button (Copilot Autofix) |
| Artifact `security-reports-all` | all reports: SARIF, JSON, HTML (ZAP), JUnit XML, `SUMMARY.md` |
| Security tab -> Dependabot | a second, independent SCA source to compare with Trivy |

---

## 4. Each job in detail

### 4.1 `tests`: functional and security tests

**What it does.** Installs dependencies and runs pytest twice:

1. `pytest -m "not security"`: functional (regression) tests. They check that
   the application works: login, search, orders. If any of them fails, the
   job fails, because a patch that breaks functionality is not a fix.
2. `pytest -m security`: security tests. Each one sends an attack (for
   example `'` into the search, `<script>` into `/hello`, a request for
   someone else's order) and expects safe behavior. On the vulnerable version
   they fail, which proves the vulnerability exists. The step has
   `continue-on-error: true`, so the job stays green and the number of failed
   tests goes into the quality gate.

**Output.** `junit-functional.xml`, `junit-security.xml` (standard JUnit XML,
read by `summarize.py`).

**Why it matters.** Tests are the only way to catch the IDOR (V9): a
business-logic flaw that no scanner sees.

**Inputs.** `run-tests`, `python-version`, `install-command`, `dependency-file`,
`functional-test-args`, `security-test-args`.

### 4.2 `semgrep`: pattern-based SAST

**What it does.** Semgrep reads source code and looks for patterns, for
example "an f-string that ends up in `execute()`" or "a string literal as the
second argument of `jwt.encode()`". It runs from a Docker image with:

- the registry packs `p/owasp-top-ten`, `p/python`, `p/secrets` (hundreds of
  community-maintained rules);
- custom rules from `.semgrep/custom-rules.yml` (if the file exists in the
  calling repository). For the demo application these cover SQL built from an
  f-string, a JWT key in code, MD5 for passwords, HTML built from an f-string,
  CORS `*`, `debug=True`, stack traces returned to the client and cookies
  without security flags.

`--metrics=off` disables telemetry to Semgrep. The container runs as the
runner's user (`--user`), so the reports are not owned by root.

**Output.** `semgrep.sarif` (to the Security tab and the summary),
`semgrep.json` (for people and for Phase 2).

**Strength and limitation.** It is fast (a few seconds) and custom rules are
easy to write. It does not follow data flow across functions as deeply as
CodeQL, so it can produce false positives or miss more complex cases.

**Inputs.** `run-semgrep`, `semgrep-configs`, `semgrep-custom-rules`,
`semgrep-targets`, `semgrep-image`.

### 4.3 `codeql`: data-flow SAST

**What it does.** CodeQL turns the code into a database and runs queries
against it. Rather than matching a pattern, it follows a value from its
source (for example the query parameter `q`) to a dangerous sink (for example
`cursor.execute`). The `security-extended` query pack also includes
medium-precision queries. `build-mode: none` means Python is analyzed without
a build.

**Output.** SARIF goes straight to the Security tab, with a copy in
`reports/codeql/` for the summary.

**Copilot Autofix.** CodeQL alerts in the Security tab have a "Generate fix"
button. It is free for public repositories and is the second AI tool to
compare in Phase 2.

**Important.** Do **not** enable "CodeQL default setup" under Settings ->
Code security, because it conflicts with this job (this is "advanced setup").

**Inputs.** `codeql-languages` (empty = job skipped), `codeql-queries`.

### 4.4 `trivy`: SCA (dependencies, secrets, Dockerfile, image)

**What it does.** Two scans:

1. **Trivy fs** scans the repository files with three scanners:
   - `vuln`: compares `requirements.txt` (and other manifest files) with a
     database of known vulnerabilities (CVE, GHSA);
   - `secret`: looks for keys, tokens and passwords in files;
   - `misconfig`: checks the Dockerfile (for example, a container without
     `USER` runs as root).
2. **Trivy image** builds the application's Docker image and scans every
   package in it: Python libraries, but also the system (Debian) packages of
   the base image. `--ignore-unfixed` shows only vulnerabilities that have a
   fix.

Each scan runs once, in JSON format, and the SARIF is produced by conversion
(`trivy convert`). JSON is the fuller report for reading; SARIF goes to the
Security tab and the summary.

**Why the image is scanned as a `.tar`.** The image is exported with
`docker save` and Trivy reads it as a file. The alternative would be to give
the Trivy container access to the Docker socket, and access to the socket is
access to the whole host. If the tool is compromised (see section 6), that is
a disaster.

**Output.** `trivy-fs.json/.sarif`, `trivy-image.json/.sarif`.

**Inputs.** `run-trivy`, `dockerfile`, `docker-context`, `trivy-image`.
If the repository has no Dockerfile, the image scan is skipped and the fs
scan still runs.

### 4.5 `dast`: OWASP ZAP against the running application

**What it does.** The `zap-scans` input is a list of ZAP scans. Each scan is
its own job (a GitHub Actions `matrix`), so the scans run in parallel and
each gets its own fresh instance of the application. This matters because an
active scan writes data into the database (for example comments containing
XSS payloads), and that must not affect another scan.

| Scan | ZAP script | Logged in | What it does |
|---|---|---|---|
| `baseline` | `zap-baseline.py` | no | spider + passive analysis of responses, no attacks. Findings: missing CSP, missing anti-clickjacking header, cookie without flags |
| `full` | `zap-full-scan.py` | no | spider (follows links from the home page) + active attacks on everything it finds. Covers the HTML part of the application |
| `api` | `zap-api-scan.py` | no | reads the OpenAPI specification, so it knows every endpoint and parameter, and attacks each one: SQL injection, XSS, path traversal and others. Example: `/search?q='` returns 500 |
| `api-auth` | `zap-api-scan.py` | yes | same as `api`, but every request carries a logged-in user's token, so ZAP gets past `401` and attacks the protected endpoints |
| `full-auth` | `zap-full-scan.py` | yes | same as `full`, with a logged-in user (for applications with HTML pages behind a login) |

The default is `["baseline","api"]`. The demo caller uses
`["baseline","full","api","api-auth"]`. `full-auth` adds nothing for the
demo application, because none of its HTML pages is behind a login.

**Steps of one DAST job.**

1. Builds the image from the Dockerfile and starts the application in a
   container, on a port bound only to the runner's `127.0.0.1`.
   The application's environment variables come from the `app-env` secret
   and are passed as `--env-file`, so they are never printed to the log.
2. `wait-for-app.sh` waits for `health-path` to return HTTP 200 (at most
   90 s). If the container exits, it prints its logs right away.
3. `zap-scan.sh <scan>` runs ZAP. Local scanning uses the same script, so
   the CI scan and the local scan are identical. Active scans are limited
   to `zap-max-minutes` minutes (the ZAP option
   `scanner.maxScanDurationInMins`).
4. The application logs are kept (`app-<scan>.log`) and the container is
   removed.

**Authenticated scan (`api-auth`, `full-auth`) and login verification.**
Without a login, ZAP gets `401` on a protected endpoint and stops there:
everything behind the login stays untested. So before ZAP runs,
`zap-scan.sh` calls `zap-login.py`, which does the following:

1. **Login.** Sends `POST zap-auth-login-path` with the data from the
   `zap-auth-credentials` secret (JSON or form, according to
   `zap-auth-login-format`). For `zap-auth-type: bearer` it takes the
   `zap-auth-token-field` field from the JSON response and builds the header
   `Authorization: Bearer <token>`. For `cookie` it takes the cookies from
   `Set-Cookie` and builds the header `Cookie: ...`.
2. **Login check (before the scan).** It sends two requests to
   `zap-auth-verify-path`: without the login it must be rejected (401, 403
   or a redirect to the login page), with the login it must return 2xx. If
   the login does not grant access, the job fails immediately. Without this
   check, an "authenticated" scan with a wrong token would be an ordinary
   anonymous scan under the wrong name, and you would only notice it in the
   report. For the demo application: `/orders/1` returns 401 without a token
   and 200 with one.
3. **Handing it to ZAP.** The header is written to a temporary file
   (permissions `600`) as `ZAP_AUTH_HEADER`, `ZAP_AUTH_HEADER_VALUE` and
   `ZAP_AUTH_HEADER_SITE`, and ZAP receives it through
   `docker run --env-file`. ZAP reads these variables itself and adds the
   header to every request, but only to the application's host
   (`ZAP_AUTH_HEADER_SITE`), so the token is not sent to other addresses
   that appear in responses. The token is masked in the GitHub log
   (`::add-mask::`) and appears neither on the command line nor in the
   reports.
4. **Login check (after the scan).** The same request is repeated with the
   same token. If it no longer works (token expired, the scan hit a logout
   or a password change), a warning is printed: part of the scan may have
   run without the login.

How you can see that ZAP really was logged in: compare the application
logs. In `app-api.log` (scan without login), ZAP's requests to
`/orders/{id}` get 401 (7 times locally). In `app-api-auth.log`, none of
ZAP's requests gets 401: the same requests get 404 (no order with that
number exists), and the application only reaches that check after it has
accepted the token. The only two 401 responses in that log are the login
check without a token, before and after the scan.

In the demo application `api` and `api-auth` produce the same number of
findings, because the only protected endpoint (`/orders/{id}`) has no
vulnerability that ZAP can find by attacking it (its vulnerability is IDOR,
see below). In an application with more protected endpoints the difference
is large: everything behind the login otherwise stays untested.

**What even the authenticated scan does not catch.** IDOR (V9): user
`alice` reads user `bob`'s order. ZAP is logged in as one user and does not
know who owns which order, so it cannot conclude that the response should
not be 200. Only the test `test_idor_other_users_order_is_hidden`, which
uses two users, catches it. This is a good example of the limits of
automated tools.

**Rules.** `.zap/rules.tsv` (if present) tells ZAP which rules to ignore
(`IGNORE`) and which to treat as `FAIL`.

**ZAP exit codes.** 0 = no findings, 1 = FAIL findings, 2 = WARN findings,
3 = scan error. Codes 1 and 2 do not fail the job, because the quality gate
decides about findings. Code 3, a failed login or a failed login check fail
the job, because the scan was not done properly.

**Output.** For each scan `zap-<scan>.html/.json/.md` and `app-<scan>.log`,
in the artifact `reports-dast-<scan>`. The HTML reports are the most
readable for the course report.

**Inputs.** `run-dast`, `app-port`, `health-path`, `openapi-path`,
`zap-scans`, `zap-max-minutes`, `zap-rules-file`, `zap-image`,
`zap-auth-login-path`, `zap-auth-login-format`, `zap-auth-type`,
`zap-auth-token-field`, `zap-auth-verify-path`; secrets `app-env` and
`zap-auth-credentials`.

### 4.6 `summary`: summary and quality gate

**What it does.** Waits for all other jobs (`needs`, with `if: always()`, so
it runs even when a job fails), downloads all artifacts and runs
`summarize.py`.

`summarize.py` uses only the Python standard library and maps three different
formats onto one scale (high / medium / low):

| Format | Tools | How severity is determined |
|---|---|---|
| SARIF | Semgrep, CodeQL, Trivy | `security-severity` (CVSS score): 7.0 or more = high, 4.0 to 7.0 = medium, below 4.0 = low. Without a score the SARIF `level` is used: error = high, warning = medium, note = low |
| ZAP JSON | all ZAP scans (each one is its own row in the table) | `riskcode`: 3 = high, 2 = medium, 1 = low, 0 (info) is not counted |
| JUnit XML | pytest | number of tests and number of failed tests |

The result is written to `reports/SUMMARY.md` and to `$GITHUB_STEP_SUMMARY`,
so the table appears directly on the run page.

In addition, if any job failed or was cancelled, the summary job fails with a
message pointing to that job's logs.

---

## 5. Quality gate

The gate is the rule that decides whether the build passes.

| State | When | Behavior |
|---|---|---|
| **Off** (default) | Phase 1, vulnerable version | findings are recorded, the build stays green |
| **On** | Phase 3, after the fixes | the build fails if there is at least one high-risk finding in any tool, at least one failing security test, or at least one failing functional test |

Turning it on for the demo application:

- permanently: Settings -> Secrets and variables -> Actions -> **Variables** -> `SECURITY_GATE` = `true`;
- once: Actions -> Security pipeline -> Run workflow -> `enforce_gate`.

In another repository the gate is turned on with the input `enforce-gate: true`.

---

## 6. Supply chain protection

### 6.1 Why this matters: incident CVE-2026-33634

In March 2026 attackers rewrote almost every version tag of the GitHub action
`aquasecurity/trivy-action` and used it to steal secrets from CI pipelines.
Anyone using `uses: aquasecurity/trivy-action@v0.x` was running malicious code
overnight. The same attack hit the Trivy Docker images 0.69.4, 0.69.5 and
0.69.6. It is an example of **OWASP A03:2025 Software Supply Chain Failures**.

Lesson: a tag (`v4`, `0.69.3`, `stable`) is just a pointer that the owner, or
an attacker who takes over the account, can move to different code. A commit
SHA or an image digest is a fingerprint of the content and cannot change.

### 6.2 Measures in this pipeline

| Measure | Where | What it prevents |
|---|---|---|
| Tools run from official Docker images, not through third-party actions | `semgrep`, `trivy`, `dast` jobs | an attack like the one on `trivy-action` |
| Images pinned to a digest: `name:tag@sha256:...` | `*-image` inputs, `scan-local.sh` | a rewritten tag on Docker Hub or GHCR. Docker ignores the tag and uses the digest |
| Trivy at 0.69.3, the last version before the compromise (image built on 3 March 2026) | input `trivy-image` | the malicious versions 0.69.4 to 0.69.6 |
| ZAP at the exact version 2.17.1 instead of `stable` | input `zap-image` | uncontrolled tool changes between runs |
| The only actions are GitHub's official ones, pinned to a full commit SHA (tag in a comment) | every `uses:` line | a rewritten action tag |
| Trivy reads the image from a `.tar` file, without the Docker socket | `trivy` job | a compromised scanner with access to the whole host |
| `persist-credentials: false` on every checkout | all jobs | the GitHub token staying in `.git/config`, readable by tools that run later |
| Least privilege: `contents: read`, and `security-events: write` only for jobs that upload SARIF | `permissions:` | token misuse |
| download-artifact v8 verifies the hash of every artifact | `summary` job | a report swapped between jobs |
| Application secrets go through `--env-file` outside the working folder | `dast` job | secrets leaking into the log or an artifact |
| The ZAP login token is masked in the log, reaches ZAP through `--env-file`, and the header is sent only to the application's host (`ZAP_AUTH_HEADER_SITE`) | `zap-scan.sh`, `zap-login.py` | the token leaking into the log, a report, or to a third-party host the application links to |
| Pipeline scripts are fetched from exactly the commit the workflow was loaded from | `summary`, `dast` | a workflow of one version running scripts of another |
| Dependabot opens PRs for new versions of actions and the base image | `.github/dependabot.yml` | stale pins with known vulnerabilities |

### 6.3 Current versions

| Component | Version | Pin |
|---|---|---|
| actions/checkout | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| actions/setup-python | v7.1.0 | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` |
| actions/upload-artifact | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| actions/download-artifact | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` |
| github/codeql-action (init, analyze, upload-sarif) | v4.39.6 | `819595899d1cfe1cc8699600736abce75d59edb3` |
| Semgrep | 1.189.0 | `sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40` |
| Trivy | 0.69.3 | `sha256:bcc376de8d77cfe086a917230e818dc9f8528e3c852f7b1aff648949b6258d1c` |
| OWASP ZAP | 2.17.1 | `sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` |

Every action SHA was checked against two sources (`gh api` and
`git ls-remote`). The digests were taken with
`docker inspect --format '{{index .RepoDigests 0}}'`.

---

## 7. How the pipeline is packaged

### 7.1 Reusable workflow

GitHub Actions offers two ways to package automation: *actions* (a single
step) and *reusable workflows* (a whole set of jobs). The pipeline has six
parallel jobs on separate machines, so a reusable workflow is the right fit.

`devsecops-pipeline.yml` starts with:

```yaml
on:
  workflow_call:
    inputs:   { ... }   # everything that differs between projects
    secrets:  { app-env }
```

Everything that depends on the project (Python version, paths, port, Semgrep
rules, CodeQL languages) is an input with a sensible default. Nothing inside
the workflow is specific to the demo application.

### 7.2 How the pipeline gets its own scripts

Problem: when repository B calls a workflow from repository A, the
`actions/checkout` step checks out repository **B** (the caller), not A. The
scripts `summarize.py`, `wait-for-app.sh`, `zap-scan.sh` and `zap-login.py` live in A.

Solution: the `dast` and `summary` jobs check out the pipeline repository a
second time, into the `.devsecops/` folder:

```yaml
- uses: actions/checkout@<sha>
  with:
    repository: ${{ job.workflow_repository }}   # the repo that contains this workflow file
    ref: ${{ job.workflow_sha }}                 # the exact commit it was loaded from
    path: .devsecops
    sparse-checkout: devsecops-pipeline/scripts  # only the scripts, not the whole repo
```

`job.workflow_repository` and `job.workflow_sha` describe the file that
defines the current job, which is the reusable workflow, not the caller. The
scripts are therefore always the same version as the workflow. If the caller
pinned `@abc123`, it also gets the scripts from `abc123`. A step before the
checkout prints these values and fails with a clear message if they are not
available (for example on GitHub Enterprise Server).

### 7.3 The caller in this repository

`.github/workflows/security.yml` is the entire "integration" code of the demo
application:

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

`alice` / `alice123` is a test account from the demo application's seed data
(`app/db.py`), so it does not need to be hidden. If the repository secret
`ZAP_AUTH_CREDENTIALS` is set, it is used instead. In a real project the
login data always goes through a secret, and always for a dedicated test
account, never for a real user.

The `./` path means "same repository, same commit". Every change to the
pipeline is therefore tested against the demo application in the same pull
request.

---

## 8. Using the pipeline in another repository

### 8.1 Steps

1. Copy `devsecops-pipeline/templates/security.yml` to
   `<your-repo>/.github/workflows/security.yml`.
2. Replace `<commit-sha>` with the full SHA of a commit in this repository:
   ```bash
   gh api repos/hodzicmirza/devsecops-pipeline/commits/main --jq .sha
   ```
   Do not use `@main`: a branch moves, a SHA does not (section 6).
3. Adjust `with:` to your project (table below).
4. If your repository is not public: Settings -> Actions -> General -> Access
   must allow access to this repository, or this repository must be public.
5. Push. "Security pipeline" appears on the Actions tab.

### 8.2 Minimal example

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
      zap-scans: '["baseline","full"]'   # no OpenAPI, so no api scan
```

The caller must grant `security-events: write`, because a called workflow
cannot get more permissions than its caller gives it.

### 8.3 All inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `run-tests` | boolean | `true` | run the `tests` job |
| `python-version` | string | `3.12` | Python version for tests and the summary |
| `install-command` | string | `pip install -r requirements-dev.txt` | install test dependencies |
| `dependency-file` | string | `requirements-dev.txt` | file used as the pip cache key |
| `functional-test-args` | string | `-m "not security"` | pytest arguments for tests that must pass |
| `security-test-args` | string | `-m security` | pytest arguments for security tests; empty = skip |
| `run-semgrep` | boolean | `true` | run Semgrep |
| `semgrep-configs` | string | `p/owasp-top-ten p/python p/secrets` | registry packs or paths, space-separated |
| `semgrep-custom-rules` | string | `.semgrep/custom-rules.yml` | custom rules; used if the file exists |
| `semgrep-targets` | string | `.` | what Semgrep scans |
| `codeql-languages` | string | `python` | e.g. `python,javascript-typescript`; empty = skip CodeQL |
| `codeql-queries` | string | `security-extended` | or `security-and-quality` |
| `run-trivy` | boolean | `true` | run Trivy fs and image |
| `dockerfile` | string | `Dockerfile` | for the Trivy image scan and DAST |
| `docker-context` | string | `.` | build context |
| `run-dast` | boolean | `true` | run ZAP |
| `app-port` | number | `8000` | application port inside the container |
| `health-path` | string | `/health` | path that returns 200 when the app is ready |
| `openapi-path` | string | `/openapi.json` | OpenAPI specification; needed for `api` and `api-auth` |
| `zap-scans` | string (JSON list) | `["baseline","api"]` | which ZAP scans run, each in its own job: `baseline`, `full`, `api`, `api-auth`, `full-auth` |
| `zap-max-minutes` | number | `10` | maximum duration of the active part of one scan |
| `zap-rules-file` | string | `.zap/rules.tsv` | ZAP rules; used if the file exists |
| `zap-auth-login-path` | string | `/login` | path that receives the login POST |
| `zap-auth-login-format` | string | `json` | `json` or `form` (how the login data is sent) |
| `zap-auth-type` | string | `bearer` | `bearer` (token from the JSON response goes into `Authorization`) or `cookie` (cookies from `Set-Cookie`) |
| `zap-auth-token-field` | string | `access_token` | field holding the token in the JSON response; dots for nesting (`data.token`) |
| `zap-auth-verify-path` | string | empty | a protected path: must be rejected without login and return 2xx with it. Strongly recommended |
| `enforce-gate` | boolean | `false` | turn the quality gate on |
| `semgrep-image` | string | pinned digest | Semgrep version |
| `trivy-image` | string | pinned digest | Trivy version |
| `zap-image` | string | pinned digest | ZAP version |

| Secret | Description |
|---|---|
| `app-env` | application environment variables for the DAST job, one per line (`KEY=value`) |
| `zap-auth-credentials` | login data for the test user as a JSON object, for example `{"username":"tester","password":"..."}`; required for `api-auth` and `full-auth` |

### 8.4 Projects not written in Python

Semgrep, CodeQL, Trivy and ZAP work for most languages. For a Node.js project,
for example: `run-tests: false` (or your own test job in your workflow),
`semgrep-configs: "p/owasp-top-ten p/javascript p/secrets"`,
`codeql-languages: javascript-typescript`. Trivy and ZAP need no changes as
long as there is a Dockerfile.

---

## 9. Maintenance

### 9.1 Updating the pipeline in other repositories

A new version of the pipeline is a new commit in this repository. Other
repositories get it only when they change the SHA in their `uses:` line. An
upgrade is therefore always a deliberate decision that goes through a pull
request and the pipeline.

### 9.2 Actions and base image (automatic)

`.github/dependabot.yml` checks weekly for new versions of the GitHub actions
and of the base image in `Dockerfile` (`python:3.12-slim`) and opens a pull
request with the new SHA or digest. Dependabot understands the
`@<sha> # vX.Y.Z` format and updates the comment as well.

`pip` is deliberately not included: `app/requirements.txt` contains vulnerable
versions that are part of the assignment and are fixed by hand in Phase 2.
Dependabot **alerts** for them still work.

### 9.3 Tool images (manual)

Dependabot cannot see the Semgrep, Trivy and ZAP images, because they are
written as input text. To update one:

```bash
docker pull semgrep/semgrep:<new-version>
docker inspect --format '{{index .RepoDigests 0}}' semgrep/semgrep:<new-version>
```

Put the resulting digest into `devsecops-pipeline.yml` (input default) and
into `devsecops-pipeline/scripts/scan-local.sh`. For Trivy, first confirm that
Aqua Security has officially marked that version as safe.

### 9.4 Checking the workflows

```bash
go install github.com/rhysd/actionlint/cmd/actionlint@latest
~/go/bin/actionlint
```

`.github/actionlint.yaml` ignores one message: actionlint v1.7.12 does not yet
know `job.workflow_repository` and `job.workflow_sha`.

---

## 10. Local scanning

`devsecops-pipeline/scripts/scan-local.sh` runs the same tools, with the same
pinned images, locally. It is useful for checking a fix before pushing.

```bash
bash devsecops-pipeline/scripts/scan-local.sh            # tests, semgrep, trivy, dast, summary
bash devsecops-pipeline/scripts/scan-local.sh trivy      # a single step
```

The script scans the project in the current directory, so it also works for
other repositories:

```bash
cd ~/other-project
SEMGREP_CONFIGS="p/owasp-top-ten p/javascript" OPENAPI_PATH="" APP_PORT=3000 \
  bash ~/devsecops-pipeline/devsecops-pipeline/scripts/scan-local.sh
```

The configurable variables are described at the top of the script
(`SEMGREP_CONFIGS`, `SEMGREP_TARGETS`, `DOCKERFILE`, `APP_PORT`,
`HEALTH_PATH`, `OPENAPI_PATH`, `ZAP_SCANS`, `ZAP_MAX_MINUTES`, `ZAP_RULES`,
`ZAP_AUTH_*`, `APP_ENV_FILE`, `SECURITY_GATE`).

Locally, the ZAP scans `baseline full api api-auth` run by default, one
after another, each with a fresh container. `api-auth` is skipped if no
login data is given. For the demo application:

```bash
ZAP_AUTH_CREDENTIALS='{"username":"alice","password":"alice123"}' \
  bash devsecops-pipeline/scripts/scan-local.sh dast
```

Just one scan, shorter:

```bash
ZAP_SCANS="api-auth" ZAP_MAX_MINUTES=5 \
  ZAP_AUTH_CREDENTIALS='{"username":"alice","password":"alice123"}' \
  bash devsecops-pipeline/scripts/scan-local.sh dast
```

Differences from CI:

- CodeQL does not run locally (it needs the CodeQL CLI and a GitHub license
  for private repositories); you see its results only in CI.
- The Trivy cache (vulnerability database) lives in the `trivy-cache` Docker
  volume; the database is downloaded only the first time.
- On Docker Desktop (macOS/Windows) ZAP targets `host.docker.internal`,
  because `--network host` does not behave there as it does on Linux.

---

## 11. Demo application and planted vulnerabilities

The application is a work-equipment shop with login (JWT), product search,
orders and a simple HTML page. Twelve vulnerabilities from different
OWASP 2025 categories were planted in it:

| OWASP 2025 category | Examples in the application |
|---|---|
| A01 Broken Access Control | IDOR on orders |
| A02 Security Misconfiguration | debug enabled, CORS `*` with credentials, no security headers, cookie without flags, container runs as root |
| A03 Software Supply Chain Failures | PyJWT 2.3.0, Jinja2 3.1.2 with known CVEs |
| A04 Cryptographic Failures | JWT key in code, MD5 for passwords |
| A05 Injection | SQL injection, reflected XSS |
| A10 Mishandling of Exceptional Conditions | stack trace returned to the client |

The detailed list (location, CWE, which tool should catch it, which test
proves it) is in `docs/RANJIVOSTI.md` (Bosnian). When you give vulnerable
code to an AI in Phase 2, give it only the code snippet and the finding from
the report, never that file.

Change rules: the vulnerabilities in `app/` and the tests in
`tests/test_security.py` are not changed outside Phase 2. Remediation is done
by hand, with AI assistance, and documented.

---

## 12. Workflow by phase (Topic 4)

### Phase 1: scanning the vulnerable version

1. A public GitHub repository (CodeQL, the Security tab and Copilot Autofix
   are free only for public repositories).
2. Push to `main`. All jobs must be green, with the gate off.
3. `git tag v1-ranjivo && git push --tags` ("ranjivo" = "vulnerable")
4. Download the `security-reports-all` artifact. These are the "before" reports.

### Phase 2: AI remediation

One branch and one pull request per vulnerability:

```bash
git checkout -b fix/sqli
# AI prompt -> apply the patch -> locally: pytest and scan-local.sh
git commit -am "fix: SQL injection in /search (AI patch + manual corrections)"
git push -u origin fix/sqli   # open a PR; the pipeline runs on the PR
```

On the PR, the pipeline shows whether the finding is gone and whether the
functional tests still pass. Document everything with
`docs/AI-SANACIJA-PREDLOZAK.md` (Bosnian template).

An AI service API key, if you use one in scripts, goes into GitHub Secrets or
a local `.env` (already in `.gitignore`), never into code. Otherwise Semgrep
(`p/secrets`) and Trivy (the `secret` scanner) report it immediately.

### Phase 3: verification

1. Merge all PRs into `main`.
2. Turn the gate on (`SECURITY_GATE` = `true`, section 5).
3. The pipeline must be green with the gate on: no high-risk findings, all
   functional and security tests pass.
4. `git tag v2-zakrpljeno && git push --tags` ("zakrpljeno" = "patched") and
   download the "after" reports.

---

## 13. GitHub repository settings

| Where | What | Why |
|---|---|---|
| Settings -> Code security | enable **Dependabot alerts** | a second SCA source to compare with Trivy |
| Settings -> Code security | do **not** enable CodeQL default setup | it conflicts with the `codeql` job |
| Settings -> Secrets and variables -> Actions -> Secrets | optional `JWT_SECRET` | after fix V2; without it CI uses a test value |
| Settings -> Secrets and variables -> Actions -> Variables | `SECURITY_GATE` = `true` in Phase 3 | turns the quality gate on |
| Settings -> Branches | protect `main` with required checks `devsecops / Funkcionalni i sigurnosni testovi` and `devsecops / Sazetak i quality gate` | a PR cannot be merged unless the pipeline passes |

---

## 14. Phase 1 results

Run on the vulnerable version (gate off):

| Tool | High | Medium | Low | Total |
|---|---:|---:|---:|---:|
| CodeQL | 4 | 1 | 0 | 5 |
| Semgrep | 5 | 8 | 0 | 13 |
| Trivy fs (dependencies, secrets, Dockerfile) | 9 | 9 | 1 | 19 |
| Trivy image | 18 | 41 | 23 | 82 |
| ZAP API scan (active) | 3 | 3 | 10 | 16 |
| ZAP API scan with login (active) | 3 | 3 | 10 | 16 |
| ZAP Baseline (passive) | 0 | 3 | 7 | 10 |
| ZAP Full scan (active, spider) | 5 | 4 | 7 | 16 |
| **Total** | **47** | **72** | **58** | **177** |

Tests: 13 of 13 functional tests pass, 9 of 9 security tests fail.

What each tool caught:

- **Semgrep:** SQL injection, JWT key in code, XSS, MD5, `debug=True`, CORS
  `*`, stack trace returned to the client, cookie without flags.
- **CodeQL:** SQL injection, XSS, MD5, Jinja2 without autoescape, stack trace.
  It did not catch the JWT key in code (a good example for comparing tools).
- **Trivy:** PyJWT 2.3.0 (CVE-2022-29217 and others, one CRITICAL), Jinja2
  3.1.2 (5 CVEs), Dockerfile without `USER`, JWT tokens in code. The image scan
  also finds vulnerable system packages in the base image.
- **ZAP:** confirmed SQL injection and reflected XSS (active `api` and
  `full` scans; `full` also finds them through the spider, without OpenAPI), missing
  CSP and anti-clickjacking headers, error 500 on `/products/10`.
- **No tool:** IDOR (V9). Only the test `test_idor_other_users_order_is_hidden`
  catches it.

---

## 15. Troubleshooting

| Problem | Cause and fix |
|---|---|
| The `summary` job reports that `job.workflow_repository` is not available | GitHub Enterprise Server does not have these properties yet. They work on github.com. |
| The CodeQL job fails with a configuration message | "CodeQL default setup" is enabled; disable it under Settings -> Code security |
| DAST: "Kontejner ... se ugasio prije nego sto je aplikacija proradila" (the container exited before the app started) | the application does not start; its log is printed right below the message (most often a variable is missing from `app-env`) |
| DAST: timeout after 90 s | wrong `app-port` or `health-path` |
| The ZAP job fails with exit code 3 | ZAP could not scan (for example, `openapi-path` does not return a valid OpenAPI document) |
| `sken 'api' trazi openapi-path` (scan 'api' needs openapi-path) | `zap-scans` contains `api` or `api-auth`, but `openapi-path` is empty. Remove those scans or set the path |
| `ZAP_AUTH_CREDENTIALS nije postavljen` (not set) | `zap-scans` contains an `*-auth` scan, but the `zap-auth-credentials` secret is not passed |
| `POST /login je vratio HTTP 401` (returned HTTP 401) | wrong username or password in `zap-auth-credentials`, or the wrong `zap-auth-login-format` |
| `U odgovoru ... nema polja 'access_token'` (no 'access_token' field in the response) | the application returns the token under another name; set `zap-auth-token-field` |
| `... sa prijavom vraca HTTP 401, a ocekuje se 2xx` (returns 401 with login, 2xx expected) | the login works, but the token does not grant access; usually the wrong `zap-auth-type`, or the application expects a different header |
| Warning `... je dostupan i BEZ prijave` (reachable WITHOUT login) | `zap-auth-verify-path` is not a protected path, so it proves nothing; pick a path that returns 401/403 without a login |
| Warning after the scan `Sesija je vjerovatno istekla` (session probably expired) | the token expired or the active scan hit a logout; part of the scan may have run without the login. Extend the token lifetime for the test account or lower `zap-max-minutes` |
| Locally: ZAP cannot reach the app on macOS/Windows | Docker Desktop; the script then uses `host.docker.internal` automatically |
| Locally: old reports are owned by root | they come from an older version of the script; delete `reports/` (`rm -rf reports`) |
| Warning "Process completed with exit code 1" in the `tests` job | expected: these are the security tests that deliberately fail on the vulnerable version |
| `context not found` or `no builder "." found` in a Docker step | an environment variable is named `DOCKER_CONTEXT` (or another name the Docker CLI reads). The pipeline uses `BUILD_CONTEXT` for that reason |
| Another repository: "workflow was not found" | wrong SHA, or a private repository without access permission (section 8.1) |

---

## 16. Division of work

| Member | Main responsibility | AI remediation |
|---|---|---|
| 1 | Application, Docker, tests | V1 SQL injection |
| 2 | Pipeline, Semgrep, CodeQL | V2 Hardcoded secret |
| 3 | Trivy, ZAP, summary | V10 Vulnerable library |
| 4 | Report, tables, presentation | V4 to V6 Configuration |
