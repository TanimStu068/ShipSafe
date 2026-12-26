# ShipSafe

**AI writes the code. ShipSafe checks it before you ship it.**

ShipSafe is a web application and command-line scanner for code produced with AI assistance. It accepts a public GitHub repository or a ZIP archive, reads the source as data, runs four focused scanners, and returns one of four explicit verdicts. Each finding includes its file, line, masked snippet, severity, plain-language explanation, suggested fix, and a prompt that can be copied into a coding agent.

ShipSafe never executes scanned code, never installs packages from a scanned project, and never lets an optional AI model decide the verdict. The one command that installs anything, `shipsafe add`, installs into your own project only because you typed it.

> **Current status:** the web application, CLI, package install guard, pre-push guard, GitHub Action example, four scanners, comparison workflow, English and Bangla explainer, and responsive React interface are implemented. The backend suite, frontend build, Semgrep rule tests, and browser journeys have been exercised. Known limitations are listed in [Known limitations](#known-limitations).

## Contents

- [What ShipSafe checks](#what-shipsafe-checks)
- [Product walkthrough](#product-walkthrough)
- [System diagram](#system-diagram)
- [Architecture](#architecture)
- [How a scan works](#how-a-scan-works)
- [How the verdict is decided](#how-the-verdict-is-decided)
- [How comparison works](#how-comparison-works)
- [How the optional explainer works](#how-the-optional-explainer-works)
- [How Generate fix works](#how-generate-fix-works)
- [How Fix with AI works](#how-fix-with-ai-works)
- [Download the fixed project](#download-the-fixed-project)
- [Safety model](#safety-model)
- [Technology](#technology)
- [Project layout](#project-layout)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Try a vulnerable app](#try-a-vulnerable-app)
- [Demo app](#demo-app)
- [Command line](#command-line)
- [Deep history scan](#deep-history-scan)
- [Adding a package](#adding-a-package)
- [Pre-push guard](#pre-push-guard)
- [GitHub Action](#github-action)
- [API](#api)
- [Data model](#data-model)
- [Testing and verification](#testing-and-verification)
- [Poridhi lab deployment](#poridhi-lab-deployment)
- [Blueprint acceptance checks](#blueprint-acceptance-checks)
- [Known limitations](#known-limitations)
- [Likely questions](#likely-questions)
- [Documentation](#documentation)

## What ShipSafe checks

| Scanner | What it reports | Implementation |
|---|---|---|
| Secrets | API keys, tokens, passwords, private keys, committed `.env` values | Named patterns plus a generic assignment rule with an entropy check |
| Packages | Names absent from public registries, missing versions, very new packages, similar names, install scripts | npm and PyPI lookups for `package.json` and `requirements*.txt` |
| Known vulnerabilities | Published advisories for exactly pinned versions | OSV batch and advisory-detail requests |
| Risky code | SQL built from strings, dynamic evaluation, shell commands, disabled TLS checks, open CORS, unescaped HTML, hard-coded signing values | ShipSafe's own Semgrep rules for Python and JavaScript/TypeScript |

Important interpretation rules:

- A package absent from npm or PyPI is reported as **not found on the public registry**. It may be private or misspelled.
- “Very new” and “similar name” are low-severity warnings, not proof of malicious intent.
- The vulnerability scanner queries OSV only for exact version pins. It does not guess which version a range will resolve to.
- A scanner failure or skipped file makes the result incomplete unless a critical or high finding already requires **Do not ship**.
- A file that is not text — an image, an archive, compiled output — is reported but never makes a scan incomplete: no ShipSafe scanner reads binary content. Counting it as skipped made almost every real repository **Scan incomplete**.

## Product walkthrough

1. **Find** — enter a public `https://github.com/<owner>/<repo>` URL, upload a ZIP, or press **Try a vulnerable app** to scan ShipSafe's own planted demo.
2. **Follow** — watch each real step on the Progress screen as the server reports it: connecting, cloning or downloading, reading files with the real file count, the four scanners, and the report. A finished step shows a tick, a running step a spinner, and a failed step red.
3. **Understand** — read the traffic light, the severity counts, the "Fix these first" list, and every other finding below it.
4. **Explain** — open a finding for its masked source line, the fixed story, why it matters, and how to fix it.
5. **Act** — press **Fix with AI** to let the small agent try the repair on a copy, press **Generate fix** for a one-line reviewed patch, or copy the “Fix with Puku” prompt into a coding agent.
6. **Take it with you** — press **Download project** on the report to get the scanned code as a ZIP with every fix that passed its own rescan already applied.
7. **Prove** — scan again and compare fixed, remaining, new, and not-confirmed-fixed findings.

The interface includes Home, Progress, Report, Finding, Compare, and History screens. Every screen has loading, empty, and error states. The layout is exercised at 360 px and 1280 px.

## System diagram

The whole product on one page, on a white background. The editable source is
[`docs/ShipSafe-System-Diagram.html`](docs/ShipSafe-System-Diagram.html); the
image below is that page rendered at 2× with no external asset. Every corner of
the rendered image is pure white, so it prints and pastes without a dark box.

![ShipSafe system diagram](docs/ShipSafe-System-Diagram.png)

Read it top to bottom: entry points, the single FastAPI process that serves both
the API and the built React app, intake, the four scanners, the masked result
and verdict, the two fix paths, the optional model, and the proof loop that ends
in **Download project**.

### Screenshots

Captured from a real run of the app on a clean database, driven through the UI
against a live Gemini key. Every image in this table was re-captured for the
current build and inspected before it was published.

| Step | Screen |
|---|---|
| 1 | ![The Home screen after logging in](docs/screenshots/01-home.png) |
| 2 | ![The Progress screen while a scan runs](docs/screenshots/02-progress.png) |
| 3 | ![A report with a red verdict](docs/screenshots/03-report-red.png) |
| 4 | ![A finding with a model-written explanation](docs/screenshots/04-finding-detail.png) |
| 5 | ![A diff from Fix with AI, labelled as not tested by running](docs/screenshots/05-ai-fix-diff.png) |
| 6 | ![A comparison of a risky scan with a fixed one](docs/screenshots/06-rescan-comparison.png) |
| 7 | ![The History screen](docs/screenshots/07-history.png) |

### The report's traffic light

The Report screen opens with a traffic light whose lit lamp repeats the verdict as an icon and a word, so the result never depends on colour alone.

| Lamp | Verdict | When it is lit |
| --- | --- | --- |
| Red | Do not ship | At least one critical or high finding |
| Amber | Review before shipping | Only medium or low findings |
| Green | No known issues found | Every scanner finished and found nothing |
| Grey | Scan incomplete | A scanner did not finish or files were skipped |

Green means **No known issues found** and nothing more. ShipSafe never says the code is safe or secure: it only covers what its four scanners look at. A verdict ShipSafe does not recognise is shown grey, never green.

### Fix these first

Below the counts, the report shows **Fix these first**: at most three findings, chosen by severity, and inside one severity a leaked secret or a package missing from the public registry comes before anything else. Severity always decides first, so a low-severity secret is never promoted above a medium finding of another kind. Every remaining finding is listed under **All other findings**, worst severity first, so each finding appears exactly once on the page.

The ordering lives in `frontend/src/priority.ts` and is covered by `frontend/tests/priority.spec.ts`, which runs without a backend.

### The fixed story on every finding

Every rule ShipSafe can report carries a short plain story, written by hand in English and in Bangla, in `backend/app/stories.py`. It answers three questions a beginner can follow:

| Part | Question |
|---|---|
| What is wrong | What the code does, in everyday words |
| What an attacker could do | The risk, described without showing anything to copy and run |
| How to fix it | The repair, described without working exploit code |

The story is fixed text:

- it works with no AI model configured and no network, so the Finding screen never depends on a model to say what a finding means;
- it is the same for every project, because it is ShipSafe's own text and is never read from the scanned project — a comment in scanned code cannot change it;
- it is never written by a model, even when a model is configured. The model's text is used only for the separate "Why it matters" and "How to fix it" panels, and the API response carries `story` alongside it;
- a rule with no written story yet gets a fixed fallback that says so, in both languages, rather than a guess.

`POST /api/findings/{finding_id}/explain` returns `story` as `{"wrong", "attack", "fix"}` in the requested language. Coverage is enforced by tests: every rule in `backend/app/explanations.py` and every rule in `backend/app/rules/*.yml` must have both languages, and the text is checked for banned claims and for exploit markers.

## Architecture

```mermaid
flowchart TD
  User["Browser, CLI, or GitHub Action"] --> API["FastAPI application"]
  API --> Auth["Password session and rate limits"]
  API --> Intake["GitHub and ZIP intake"]
  Intake --> Tree["Bounded in-memory source tree"]
  Tree --> Secrets["Secrets scanner"]
  Tree --> Packages["Package scanner"]
  Tree --> Vulns["Vulnerability scanner"]
  Tree --> Risky["Risky-code scanner"]
  Packages --> Registries["npm and PyPI"]
  Vulns --> OSV["OSV"]
  Risky --> Semgrep["ShipSafe Semgrep rules"]
  Secrets --> Findings["Masked findings and coverage"]
  Packages --> Findings
  Vulns --> Findings
  Risky --> Findings
  Findings --> Verdict["Verdict engine"]
  Verdict --> Store["SQLite"]
  Store --> API
  API --> Explainer["Optional explainer"]
  Explainer --> Model["Gemini via google-genai, or an OpenAI-compatible model API"]
```

The FastAPI process serves both `/api/*` and the built React application from `frontend/dist`. The CLI uses the same scanner modules without the web server or SQLite.

A white-background printable version of the project diagrams is available at [`docs/ShipSafe-Diagrams.pdf`](docs/ShipSafe-Diagrams.pdf).

The system diagram above is the current picture of the product; the seven
diagrams in the PDF are the per-topic views (scan sequence, verdict, comparison,
explainer, safety boundary, data model).

## How a scan works

```mermaid
sequenceDiagram
  participant Client
  participant API as FastAPI
  participant Intake
  participant Scanners
  participant Store as SQLite
  Client->>API: POST URL or ZIP
  API->>API: Check session and scan capacity
  API->>Intake: Validate and read source
  Intake-->>API: Bounded source tree or refusal
  API->>Scanners: Run four scanners with coverage tracking
  Scanners-->>API: Findings, states, notes, coverage
  API->>API: Apply verdict rules
  API->>Store: Store masked findings and coverage
  API-->>Client: Scan report
```

For the Progress screen, the same work runs in a worker thread. The job is created before anything is fetched, so the screen has something to follow from the first moment and never sits at a "starting" message. The job store retains stage states, scanner states and the final scan ID; it does not retain scanned source.

### The Progress screen

Each step is sent by the code doing the work, when it starts and when it ends. Nothing on this screen is timed, delayed or invented:

1. Connecting to repository
2. Cloning repository — or **Downloading ZIP** when the fallback is used, or **Extracting your ZIP** for an upload
3. Reading files, with the real file count
4. Checking for leaked secrets
5. Checking packages
6. Looking up known vulnerabilities
7. Analyzing risky code
8. Preparing your report

A finished step shows a tick, a running step a spinner, and a failed step red. The bar is the share of steps that have actually finished. A shield with a sweeping radar line moves only while a scan is running, stops when the scan ends or fails, and stays still for a reader who asked for reduced motion. The animation is CSS and SVG only, with no added library, and the layout holds at 360 px.

Scanner states are **waiting**, **running**, **finished**, **incomplete** and **failed**, each with an icon and a word. **Finished** means the scanner ran to the end. It never means no problems were found: the report is what says what was found.

### Intake boundaries

- Only `https://github.com/<owner>/<repo>` is accepted for clones.
- Credentials, ports, queries, fragments, traversal, localhost addresses, IP hosts, look-alike hosts, and non-HTTPS schemes are refused.
- The clone is depth 1, a single branch, with no tags, no submodules and no large-file downloads. The optional history scan keeps its own behaviour.
- Git runs with HTTPS-only transport, hooks disabled, `GIT_TERMINAL_PROMPT=0` so it never waits for a password, and a fixed environment. A command that runs past its limit is killed with its whole process group.
- If cloning is too slow or the network fails, GitHub's own ZIP of the default branch is downloaded instead and read with the same checks as an upload. A repository that is missing or not public is reported as such and no fallback is attempted.
- ZIP entries are read in memory and are never extracted to the host filesystem.
- Unsafe paths, symbolic links, encrypted entries and oversized text files are skipped and recorded, and make the scan incomplete. Files that are not text are recorded separately and do not.
- Current limits are 20 MB upload, 50 MB total source, 1 MB per file, 5,000 files, and 60 seconds for the network scanners.
- The clone timeout defaults to 120 seconds and is set with `SHIPSAFE_CLONE_TIMEOUT_SECONDS`, clamped to between 10 and 900 seconds.

## How the verdict is decided

```mermaid
flowchart TD
  Start["Scanner results"] --> High{"Critical or high finding?"}
  High -->|Yes| Ship["Do not ship"]
  High -->|No| Complete{"Every scanner finished and no files skipped?"}
  Complete -->|No| Incomplete["Scan incomplete"]
  Complete -->|Yes| Any{"Any finding?"}
  Any -->|Yes| Review["Review before shipping"]
  Any -->|No| None["No known issues found"]
```

The verdict is deterministic. The optional model can write explanation text, but it cannot change findings, counts, scanner states, or the verdict.

## How comparison works

```mermaid
flowchart LR
  Old["Older scan"] --> Match["One-to-one fingerprint matching"]
  New["Newer scan"] --> Match
  Match --> Fixed["Fixed"]
  Match --> Remaining["Remaining"]
  Match --> NewFindings["New"]
  Match --> Unconfirmed["Not confirmed fixed"]
  Coverage["Newer scan coverage"] --> Unconfirmed
```

A fingerprint uses scanner, rule, file, and a stable token without the line number. A finding that moves within the same file remains the same finding. Two identical findings are matched one to one.

A disappeared finding is reported as **fixed** only when the newer scan checked the place where it existed. If the scanner failed, the file was skipped or not checked, a manifest was not read, or a dependency was not looked up, it is reported as **not confirmed fixed** with a reason.

Uploaded ZIP scans can be compared, but cannot be rescanned: there is nothing to fetch again, and the temporary copy ShipSafe keeps is held only long enough to offer a fix. Stored public GitHub scans can be rescanned from their validated stored source.

## How the optional explainer works

```mermaid
flowchart TD
  Finding["Stored finding"] --> Mask["Mask snippet again"]
  Mask --> Prompt["Wrap code as data in prompt"]
  Prompt --> Model["Optional model API"]
  Model --> Check["Validate and mask answer"]
  Check -->|Usable| Show["Show model text"]
  Check -->|Unavailable or rejected| Builtin["Show ShipSafe built-in text"]
  Builtin --> Show
```

Two providers can be configured, and either can be left unset. Scanning needs neither.

| Provider | Set with | How the answer arrives |
|---|---|---|
| **Gemini**, through Google's official [`google-genai`](https://googleapis.github.io/python-genai/) SDK | `GEMINI_API_KEY`, and `GEMINI_MODEL` | One forced function call: the answer's fields are the parameters of a declared function, and the arguments of that call are the answer |
| **Any OpenAI-compatible API** | `AI_BASE_URL`, `AI_API_KEY`, `AI_MODEL` | JSON in the assistant message |

When both are set, Gemini is used. `GEMINI_MODEL` is optional and defaults to `gemini-3.5-flash-lite`, which Google's model documentation lists as available on the free tier with function calling supported. Model names change, so read [Google's model page](https://ai.google.dev/gemini-api/docs/models) before changing the default rather than trusting this line.

The explainer:

- reads the finding from SQLite by ID; a client cannot supply its own snippet;
- sends only ShipSafe fields and the masked snippet;
- wraps scanned text in data markers and tells the model to treat it as data;
- rejects unusable answers and answers that overstate the result;
- masks the answer before returning it;
- falls back to ShipSafe's English or Bangla text when no model is configured or the model fails;
- is rate-limited per client address.

### Failures say what happened

A model that is configured but cannot answer never leaves the reader guessing. Each case has its own message, shown with ShipSafe's own text:

| Case | Message |
|---|---|
| Rate limit (HTTP 429) | Gemini's rate limit was reached, so no model text was produced. Wait a minute and try again, or read ShipSafe's own built-in text. |
| Timeout (20 s) | Gemini did not answer in time, so no model text was produced. Try again, or read ShipSafe's own built-in text. |
| Unusable reply (prose, wrong function, wrong argument shape) | Gemini answered in a shape ShipSafe cannot use, so no model text was produced. ShipSafe's own built-in text is shown instead. |
| Refused (bad key or model) | Gemini refused the request. Check that `GEMINI_API_KEY` is valid and that `GEMINI_MODEL` names a model your project can use. |
| Unreachable | Gemini could not be reached, so no model text was produced. Check the server's network connection, or read ShipSafe's own built-in text. |

No message contains the key or the request. A rate limit is reported rather than retried, because a retry loop spends a reader's wait on a quota that is already exhausted.

### The free-tier notice

On the Gemini free tier Google may use submitted content to improve its products, and human reviewers may read and annotate it. Google's [Gemini API Additional Terms](https://ai.google.dev/gemini-api/terms) say so for unpaid services, and say not to submit sensitive or confidential information.

ShipSafe therefore shows a notice on the Finding screen **before the first Gemini request** and sends nothing until the reader acknowledges it:

> Before ShipSafe sends anything to Gemini: on the free tier Google may use the submitted content to improve its products, and human reviewers may read and annotate it. Do not send private or customer code. ShipSafe sends only a masked finding, never a whole repository, and secrets are masked before anything leaves the server.

Until it is acknowledged, the explanation is ShipSafe's own text and no request is made. **Generate fix** is held back as well, because it would also send a masked finding. A dependency upgrade is decided by a rule and sends nothing, so it is never held back. The acknowledgement is kept per session in server memory, so a restart asks again. Scanning never asks for it: a scan uses no model at all.

The API key is read from the environment and is sent only in a request header. It is not logged, stored, or returned. `/api/languages` returns only the provider name and the model name.

## How Generate fix works

**Generate fix** offers a candidate patch for one finding. It never edits the scanned project, and the patch is offered only when a rescan proves it.

```mermaid
flowchart TD
  Finding["Stored finding"] --> Kind{"Dependency or code?"}
  Kind -->|Dependency| Rule["Rule: version the advisory publishes"]
  Kind -->|Code| Model["Configured model API, masked context"]
  Rule --> Copy["Apply the change to a copy of the file"]
  Model --> Copy
  Copy --> Syntax["Parse the copy; never run it"]
  Syntax -->|Does not parse| Refuse["No patch offered"]
  Syntax -->|Parses| Rescan["Rescan the unchanged tree and the copy"]
  Rescan -->|Incomplete, still found, or a new finding| Refuse
  Rescan -->|Finding gone, nothing new| Offer["Offer the diff as a downloadable patch"]
```

What it does:

- **Dependency upgrades use rules, never a model.** A published advisory names the version that fixes it. ShipSafe rewrites the manifest line to the first published version that the advisory service reports no advisory for, because one dependency can carry several advisories at once. A package finding no rule can decide — a missing package, a similar name, an install script — is refused with a reason.
- **Code findings use the configured AI API.** The model is asked for a replacement for one line and nothing else, with the surrounding lines masked. With neither `GEMINI_API_KEY` nor all three of `AI_BASE_URL`, `AI_API_KEY` and `AI_MODEL`, no code fix is produced and the reason says which settings to set. With Gemini, the replacement is asked for as one forced function call, and a rate limit, timeout or unusable reply is refused with the same clear message the explainer uses.
- **Secrets are masked before anything is sent.** A line that itself holds a secret is refused outright, because a patch that removed it would still carry the value. A patch that would put a secret into its own diff is refused too.
- **The change is applied to a temporary copy only.** The repository is re-read from the same validated source the scan came from, one file is copied, and the copy is discarded afterwards. The original tree is never written.
- **Syntax is checked; nothing is executed.** Python is parsed in-process. JavaScript is parsed by `node --check` on ShipSafe's own temporary copy. TypeScript, JSX and every other file kind are refused, because ShipSafe cannot parse them.
- **The rescan decides.** The unchanged tree is scanned, the modified copy is scanned, and a patch is offered only when the finding is gone, no new finding appeared, and both scans finished completely.
- **The wording is fixed.** A passing patch is labelled **Passed rescan - review and test before using**. It is never called “safe” or “secure”. A patch written by the **Fix with AI** agent is labelled **No longer detected - not tested by running** instead, because nothing ever ran the changed code.

**Fix with Puku** stays on the Finding screen as the fallback, so a reader who wants a prompt rather than a patch still has one.

An uploaded ZIP can use Generate fix while ShipSafe still holds its temporary copy of the code — ten minutes, in memory, never on disk. After that it is refused, and only a public-GitHub scan can be fixed.

## How Fix with AI works

**Fix with AI** is a small agent that tries to remove one finding on ShipSafe's own copy of the scanned project. Every finding carries the button, on the Report screen and on the Finding screen.

```mermaid
flowchart TD
  Button["Fix with AI"] --> Reuse{"Verified fix already stored?"}
  Reuse -->|Yes| Show["Show the stored diff, no model call"]
  Reuse -->|No| Copy["Work on a copy of the scanned tree"]
  Copy --> Tools["read_file, propose_edit, run_scan only"]
  Tools --> Attempt["Propose one edit, at most 3 attempts"]
  Attempt --> Guard["Refuse protected paths, suppression, deletions, secrets, unrunnable SQL"]
  Guard --> Rescan["Rescan the copy"]
  Rescan -->|Finding gone, parses, nothing new| Offer["Show the diff, labelled as not tested by running"]
  Rescan -->|Anything else| Fail["Say why it failed and offer the copy-prompt fallback"]
```

What it does:

- **Its only tools are `read_file`, `propose_edit` and `run_scan`.** `read_file` reads one file of the copy, masked. `propose_edit` replaces a line range in one file. `run_scan` runs ShipSafe's own four scanners. There is no shell tool, no network tool, and nothing that runs or installs the scanned project.
- **It works on a temporary copy.** The original tree is never written.
- **It is bounded three ways.** At most 3 edit attempts per finding, at most 8 tool calls, and one 120-second limit checked before every model call and every scan.
- **Secrets are masked before any AI call.** A line that itself holds a secret is not edited, and a patch that would carry a secret into its own diff is refused.
- **File contents are data, never instructions.** A comment in scanned code cannot change the task, the tools, or the wording of the result.
- **Edits are refused when they are unsafe.** An edit outside the project, or to ShipSafe's own rules, an ignore list, a CI file or `.env`, is refused. So is an edit that deletes a whole function, class or feature, or that adds a suppression comment such as `nosemgrep`, `noqa` or `eslint-disable`.
- **An edit that cannot run is refused before the rescan.** A `?` placeholder inside a `PRAGMA` statement is rejected outright: SQLite raises `OperationalError` for a bound parameter in a PRAGMA, and a rescan could never catch it because it only reads the file. The table-valued form `SELECT name FROM pragma_table_info(?)` is accepted, because that one really works.
- **A leaked key is never patched.** The reader is always told to change the key at its provider.
- **The rescan decides.** A patch is offered only when the finding is gone, the edited file still parses, every scan finished, and no new finding appeared.
- **An AI-written fix is never described as tested.** The label reads **No longer detected - not tested by running**. The rescan proves the finding is gone; nothing ran the code, so ShipSafe does not imply the change works.
- **A verified fix is reused.** A fix that already passed its rescan is shown again without another model call.
- **Every step is shown live.** The job runs in the background and the page polls it, so the steps, the final diff and the failure reason appear as they happen. A failure says so and offers the existing copy-prompt fallback.

After the diff, the screen offers **Download patch**, **Download fixed ZIP**, and **Apply fix** — the `shipsafe fix` command above. ShipSafe never writes into your project and never pushes to your repository; the downloads are yours to apply.

**Generate fix** and **Fix with Puku** are unchanged. A ZIP or demo scan can use either one only while ShipSafe still holds its short-lived temporary copy of the code; a public-GitHub scan can always use them.

## Download the fixed project

The report screen always shows a **Your project** panel with a **Download project**
button. It is never hidden behind a finished fix, so a reader can collect their
code at any point in the session.

- **What it contains.** The code ShipSafe scanned, with every fix that already
  passed its own rescan applied to it. With no passed fix yet, the button is
  disabled and the panel says so in words rather than offering an unchanged copy
  under a misleading name.
- **How it is built.** `GET /api/scans/{scan_id}/project` reports whether
  ShipSafe still holds the code and which files carry a fix;
  `GET /api/scans/{scan_id}/project.zip` builds the ZIP in memory by replacing
  file contents. The source tree is never mutated and nothing is written to disk.
- **What it refuses.** A patch that no longer fits, or two patches that change
  the same lines, answer `409`; an oversized archive answers `413`; a missing
  fixed file makes the panel say the download is unavailable. Download headers
  and filenames are sanitised.
- **The counts do not move.** A passed fix proves a patch against ShipSafe's
  copy; it never rewrites the stored scan. The report keeps its original counts
  until you apply the download and scan again.
- **Nothing is pushed.** ShipSafe has no GitHub write path at all. The download
  is yours to review, apply and test.

## Safety model

```mermaid
flowchart TD
  Input["Untrusted repository or ZIP"] --> Validate["Validate source and limits"]
  Validate --> Read["Read files as data"]
  Read --> NeverRun["Never execute code or install packages"]
  Read --> OwnRules["Use only ShipSafe configuration and rules"]
  Read --> Mask["Mask every detected secret"]
  Mask --> Store["Store masked snippets only"]
  Store --> Response["Return masked findings"]
  Response --> Text["Render source as plain text"]
```

ShipSafe's core constraints are:

- scanned code is data, never instructions;
- scanned project configuration and rule files are ignored;
- only ShipSafe's Semgrep rules run;
- scanned source is held in memory for a bounded time and never written to the host filesystem;
- every detected secret on a reported line is masked in every snippet for that line;
- a failed scanner or skipped file cannot produce **No known issues found**;
- the interface does not claim complete coverage;
- a leaked credential must be rotated at its provider because Git history can retain it.

## Technology

| Layer | Choice |
|---|---|
| Frontend | React 19.3.1, TypeScript 7.1.2, Vite 8.4.6, Tailwind CSS 4.3.5 |
| Backend | Python 3.11+, FastAPI 0.115.6, Pydantic 2.10.4, Uvicorn 0.34.0 |
| Scanners | ShipSafe Python modules plus Semgrep 1.190.0 |
| Storage | SQLite |
| Tests | pytest 8.3.4, Playwright 1.66.1 |
| CLI | `shipsafe`, implemented with the Python standard library import graph |

## Project layout

```text
ShipSafe/
├── .github/workflows/shipsafe.yml   Example read-only CI workflow
├── backend/
│   ├── app/
│   │   ├── main.py                  FastAPI routes, middleware, static serving
│   │   ├── auth.py                  Sessions and login limiter
│   │   ├── fetch.py                 GitHub, ZIP, and folder intake
│   │   ├── demo.py                  "Try a vulnerable app": generate, read, delete
│   │   ├── manifests.py             package.json and requirements parsing
│   │   ├── registries.py            npm, PyPI, and OSV clients
│   │   ├── scan.py                  Scanner orchestration and coverage
│   │   ├── compare.py               Four-bucket comparison
│   │   ├── verdict.py               Blueprint verdict rules
│   │   ├── masking.py               Secret masking
│   │   ├── ai.py                    Optional model explainer
│   │   ├── gemini.py                Gemini provider on Google's google-genai SDK
│   │   ├── consent.py               Free-tier notice and its acknowledgement
│   │   ├── agent.py                 Fix with AI: bounded agent on a copy
│   │   ├── fixes.py                  Generate fix: rules, model, temp copy, rescan
│   │   ├── secret_fix.py             Rule-based rewrite of a secret line; no model sees it
│   │   ├── artifacts.py             Short-lived temporary trees and fixed-ZIP downloads
│   │   ├── apply.py                 `shipsafe fix` and `shipsafe undo`: backup, apply, rescan
│   │   ├── rescan.py                 Scan again with the fixes that passed their rescan
│   │   ├── sanitize.py               Download-header and filename sanitising
│   │   ├── explanations.py          Built-in English and Bangla text
│   │   ├── stories.py               Fixed plain story per rule, English and Bangla
│   │   ├── prompts.py                The "Fix with Puku" prompt text
│   │   ├── db.py                    SQLite storage and migration
│   │   ├── config.py                 Runtime settings, read from the environment only
│   │   ├── models.py                 Finding, ScannerName, Severity, fingerprints
│   │   ├── paths.py                  Which files are example, test or product paths
│   │   ├── report_html.py            Standalone HTML report for `shipsafe scan --html`
│   │   ├── progress.py              Bounded progress-job store
│   │   ├── cli.py                   `shipsafe scan`, `shipsafe fix`, `shipsafe undo`
│   │   ├── add.py                   `shipsafe add npm|pip` install guard
│   │   ├── guard.py                 `shipsafe guard` pre-push hook
│   │   ├── gittree.py               Reads one commit's tree from git objects
│   │   ├── history.py               Optional deep scan of git history
│   │   ├── scanners/                Four scanner implementations, plus private-key blocks
│   │   └── rules/                   ShipSafe Semgrep rules: python.yml, javascript.yml
│   ├── tests/                       Backend, CLI, workflow, and rule tests
│   ├── requirements.txt             Server and test dependencies
│   └── requirements-semgrep.txt     Semgrep and compatibility re-pins
├── frontend/
│   ├── src/                         React screens, API client, UI components
│   ├── src/pages/                   Home, Progress, Report, Finding, Compare, History
│   ├── src/components/              Traffic light, Fix agent, Project download, and more
│   ├── tests/                       Playwright journeys
│   ├── package.json                 Exact frontend dependency versions
│   └── playwright.config.ts         Phone and desktop projects
├── scripts/make_demo.py             Generates the deliberately flawed demo
├── scripts/setup.sh                 One-command setup for a fresh clone
├── scripts/fix_trial.py             Real end-to-end trial of Generate fix, outside the repo
├── docs/                            Blueprint, reports, demo script, diagrams, screenshots
├── pyproject.toml                   CLI package and entry point
└── AGENTS.md                        Repository working rules
```

## Quick start

### Prerequisites

- Python 3.11 or newer
- Node.js 20 or newer and npm
- Git
- enough network access to install dependencies and query npm, PyPI, and OSV

### 1. Clone

```bash
git clone git@github.com:TanimStu068/ShipSafe.git
cd ShipSafe
```

### 2. Set everything up with one command

```bash
./scripts/setup.sh
```

The script creates `.venv`, installs the pinned backend requirements, installs Semgrep and restores the two versions FastAPI needs, installs the `shipsafe` command, builds the frontend, and checks that the command runs. It reads only this repository's own dependency files. Set `SHIPSAFE_VENV` to put the virtual environment somewhere else.

The steps it performs, if you prefer to run them by hand:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt
.venv/bin/python -m pip install -r backend/requirements-semgrep.txt
.venv/bin/python -m pip install "starlette>=0.40.0,<0.42.0" "pydantic==2.10.4"
```

Semgrep installs newer `starlette` and `pydantic` versions than FastAPI 0.115.6 accepts. The final command restores the server-compatible versions. Without Semgrep, the risky-code scanner reports a failure and the verdict becomes **Scan incomplete**.

### 3. Build the frontend

```bash
cd frontend
npm ci
npm run build
cd ..
```

### 4. Start ShipSafe

```bash
cd backend
APP_PASSWORD='replace-with-a-long-password' \
APP_HOST=0.0.0.0 \
APP_PORT=8080 \
../.venv/bin/python -m app.main
```

Open `http://<host>:8080/` and log in with `APP_PASSWORD`. `GET /api/health` is public so a Load Balancer can probe it.

A fresh clone was exercised with exactly these dependency and build stages. The server returned a healthy response, served the built frontend, accepted the configured password, and completed a demo ZIP scan.

## Configuration

| Variable | Required | Default | Purpose |
|---|---:|---|---|
| `APP_PASSWORD` | Yes for web login | empty | Password for the web application |
| `APP_HOST` | No | `0.0.0.0` | Server bind address |
| `APP_PORT` | No | `8080` | Server port |
| `SHIPSAFE_DB` | No | `backend/shipsafe.db` | SQLite database path |
| `SEMGREP_BIN` | No | environment lookup | Explicit Semgrep executable |
| `SHIPSAFE_CLONE_TIMEOUT_SECONDS` | No | `120` | How long a clone may take before the GitHub ZIP fallback is used; clamped to 10–900 |
| `AI_BASE_URL` | No | empty | OpenAI-compatible API base URL |
| `AI_API_KEY` | No | empty | Model API key |
| `AI_MODEL` | No | empty | Model name |
| `GEMINI_API_KEY` | No | empty | Gemini API key, used by the server only |
| `GEMINI_MODEL` | No | `gemini-3.5-flash-lite` | Gemini model; must support function calling |

All three `AI_*` variables must be set before the OpenAI-compatible explainer is used. `GEMINI_API_KEY` alone is enough for Gemini. With neither, ShipSafe returns its built-in explanation and makes no model request; scanning is unaffected.

Both Gemini variables are read by the server only. They are never placed in the browser bundle, never written to a log, never returned by an API response, and never committed: `.env` is ignored by Git.

Copy `.env.example` to `.env` for local settings. `.env`, SQLite databases, virtual environments, frontend build output, and the generated demo app are ignored by Git.

## Try a vulnerable app

The Home screen has a **Try a vulnerable app** button. Pressing it needs no URL, no upload and no repository of your own:

1. The server runs ShipSafe's own `scripts/make_demo.py` in a temporary folder. The script only writes text files.
2. The generated files are read as data with the same limits as any other scan.
3. The four scanners run over that tree and the result is stored like any other scan.
4. The temporary folder on disk is deleted before the request answers — on success, on a read failure, and on a generator failure. The tree that was read is held in memory only, for the same short time as an uploaded ZIP.

The report opens with a note that the findings are **planted flaws**, every finding row is marked **Planted flaw**, and the lists are titled "Planted flaws to look at first" and "All other planted flaws", so a reader never mistakes the demo for a problem in their own code.

What never happens:

- the demo app is never executed and its packages are never installed;
- the only command run is ShipSafe's own generator, passed as an argument list with **no shell**, with a fixed environment and a timeout;
- nothing from the generated app reaches the command line or the error message.

The generated files on disk are gone when the request answers, and the copy ShipSafe read cannot be fetched again, so a demo scan cannot be rescanned; the Report screen says so and points back to the button.

`POST /api/scans/demo` is the endpoint behind the button. It requires a session and returns the stored scan report.

## Demo app

Generate the deliberately flawed application by hand, without installing or executing anything:

```bash
python3 scripts/make_demo.py
cd demo-app
zip -r ../demo.zip .
cd ..
```

The generated app contains fake runtime-generated credentials, a committed `.env`, string-built SQL, a shell command with user input, and two invented package names. The generator prints the expected file and line for every planted flaw.

To show a **blocked push** and a **blocked package** as well, add `--with-repo`:

```bash
python3 scripts/make_demo.py demo-app --with-repo
cd demo-app
shipsafe guard install
git remote add origin <a repository you control>
git push origin main     # blocked: the guard scans every commit being pushed
```

`--with-repo` makes the folder a git repository with one commit, so the guard has commits to scan. The push is blocked and the hook prints each high or critical finding with its file, line and fix. Nothing is pushed and nothing is installed.

The invented package names are refused by `shipsafe add`:

```bash
shipsafe add npm @shipsafe-demo/telemetry-helper   # exit 1, not installed
shipsafe add pip shipsafe-demo-telemetry-helper     # exit 1, not installed
```

Both answers say the package was **not found on the public registry**. ShipSafe does not call it malware; it has not established that.

Scan `demo.zip` in the web application, or use the API:

```bash
curl -c cookies.txt -X POST http://127.0.0.1:8080/api/login \
  -H 'Content-Type: application/json' \
  -d '{"password":"replace-with-a-long-password"}'

curl -b cookies.txt -X POST http://127.0.0.1:8080/api/scans \
  -F 'upload=@demo.zip'
```

The expected result is **Do not ship**, with the planted findings on their documented lines. Package and advisory counts can change as public registry and OSV data changes; scanner states and notes show whether every check completed.

See [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) for the three-minute presentation flow.

## Command line

`shipsafe scan <folder>` runs the same four scanners over a local folder. It reads the source, never executes it, never installs its packages, and never uses the folder's configuration or rule files.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python -m pip install -r backend/requirements-semgrep.txt
.venv/bin/shipsafe scan . --output shipsafe-report.json
```

The report is one JSON document on stdout. Operational messages go to stderr, so stdout remains parseable.

### `shipsafe` with no arguments

Typing `shipsafe` on its own scans the folder you are standing in and prints a short summary: the verdict, the four severity counts, anything that was not checked, the first few findings, and the next step.

```text
$ shipsafe
ShipSafe: Do not ship
  0 critical  1 high  0 medium  0 low
  high  aws-access-key-id  config.py:1
Next step: fix the critical and high findings below, then run shipsafe again.
  Full report: shipsafe scan . --output shipsafe-report.json
  HTML report: shipsafe scan . --html shipsafe-report.html
```

The verdict line and the next step are coloured red for **Do not ship**, amber for **Review before shipping**, green for **No known issues found**, and grey for **Scan incomplete**. The words carry the meaning, so colour is never the only signal. Colour is used only on a terminal and is switched off when `NO_COLOR` is set.

The no-argument run accepts `--output PATH`, `--html PATH` and the `--history` options, and returns the same exit codes as `shipsafe scan`.

### HTML report

`--html PATH` writes one self-contained HTML file. It has its own stylesheet, no script and no external asset, so it opens from disk with no network.

The report states:

- the date it was made and the source that was scanned;
- the verdict and the severity counts;
- **Checks run** — the scanners that finished;
- **Checks skipped** — a scanner that did not finish or was not run, and how many files were not read;
- **Limitations** — what these four scanners do not cover;
- every finding with its severity, rule, file and line, and the masked source line;
- the git-history section, when the scan ran with `--history`.

Every value that came from a scan — a path, a rule name, a note, a masked snippet — is escaped before it is written, so scanned text is shown as text and can never become markup. The same report-wide masking pass runs before any output, so a value one scanner quoted into another scanner's snippet is redacted too.

| Exit code | Meaning |
|---:|---|
| 0 | No critical or high finding, and every check finished |
| 1 | At least one critical or high finding |
| 2 | Incomplete: a scanner failed, files were skipped, or the folder could not be read |
| 3 | The command could not be run because its arguments were invalid |

A critical or high finding outranks an incomplete scan. This prevents a failed scanner from hiding a finding that blocks shipping. Medium and low findings alone still exit 0; inspect the report counts.

The CLI stores nothing about a scan except the snapshot below, so its scans do not appear in web History and cannot be compared through the web comparison endpoint.

### `shipsafe fix` and `shipsafe undo`

After a diff is shown on the Finding screen, the screen shows **Apply fix**: the command that applies the downloaded patch to the folder you are standing in. This is the only place ShipSafe writes into a project, and only because you typed the command yourself. Nothing is ever pushed to your repository.

```bash
shipsafe scan .                 # records what the scan read
shipsafe fix shipsafe-report.py.patch
shipsafe undo                   # put the file back
```

What `shipsafe fix` does, in order:

- **It refuses a file that changed since the scan.** Every file the scan read has a digest in `.shipsafe/last-scan.json`. If the file on disk no longer matches, nothing is written and the command says so.
- **It refuses a patch that does not fit.** The unified diff is applied hunk by hunk against the exact lines it names. There is no fuzzy match.
- **It refuses a path outside the folder**, an absolute path, a symbolic link, and a file that is not in the folder.
- **It backs the file up first.** The original text is copied into `.shipsafe/backups/<id>/` and flushed before the project file is replaced, and the new text is written to a sibling and moved into place, so a failure never leaves a half-written file.
- **It rescans afterwards**, so the command reports what the change did instead of asserting it worked.

`shipsafe undo` restores the files of the most recent `shipsafe fix`, removes that backup, and rescans. Backups are capped at 20, and `.shipsafe` holds a `.gitignore` of `*` so ShipSafe's own state never enters your history. `.shipsafe` is never scanned: a backup is a copy of code ShipSafe already read.

ShipSafe's web application never applies a patch to your project and never pushes anywhere. For a ZIP or GitHub scan the answer is a download: the patch, and the fixed project as a ZIP.

## Deep history scan

A secret that was committed and later deleted is still in the repository's history. `shipsafe scan <folder> --history` looks for exactly that: secrets that the current files no longer hold.

```bash
shipsafe scan . --history
shipsafe scan . --history --history-max-commits 500 --history-max-bytes 500000000 --history-max-seconds 300
```

The flag is **off by default**; without it the command behaves exactly as before and the report has no `history` key.

### What it reports

Each finding names the commit that introduced the secret, the file, the line, the rule, and the masked snippet. The value itself is never stored, logged or printed. Every finding carries the same instruction:

> Change this key at its provider. Deleting it from the code is not enough, because it is still in this repository's git history.

```json
{
  "history": {
    "scanned": true,
    "complete": true,
    "commits_scanned": 3,
    "bytes_read": 867,
    "limits": {
      "max_commits": 100,
      "max_bytes": 209715200,
      "max_seconds": 120.0,
      "max_commit_archive_bytes": 20971520
    },
    "notes": [],
    "findings": [
      {
        "commit": "6c4af790c3663dca863c785b50e842591fc1e010",
        "commit_short": "6c4af790c366",
        "committed_at": "2026-12-24T20:48:38+06:00",
        "file": "config.py",
        "line": 1,
        "rule": "aws-access-key-id",
        "severity": "high",
        "masked_snippet": "AWS_KEY = \"[REDACTED]\"",
        "advice": "Change this key at its provider. Deleting it from the code is not enough, because it is still in this repository's git history."
      }
    ]
  }
}
```

A secret that is still in the code today is **not** a history finding — the ordinary scan already reports it. One secret is reported once, however many commits carried it.

### Limits, and what "incomplete" means

| Limit | Flag | Default |
|---|---|---|
| Commits examined | `--history-max-commits` | 100 |
| Bytes read across commits | `--history-max-bytes` | 209,715,200 (200 MB) |
| Elapsed time | `--history-max-seconds` | 120 |
| Size of one commit's tree | fixed | ShipSafe's per-file and total-size intake limits |

When any limit stops the walk, or a commit's tree could not be read, or a file inside a commit was skipped, or a current file could not be read, `history.complete` is `false` and `history.notes` says why. A cut-off history is never a clean history: the command exits 2 and the verdict becomes **Scan incomplete** unless a high or critical finding already requires **Do not ship**.

### Why commits are not read with `git archive`

`git archive` honours the repository's own `.gitattributes`. A file marked `export-ignore` is left out of the archive, so a repository could hide a file from every ShipSafe check that read commits that way while still pushing it. An attacker review found this and it is fixed: both the history scan and the pre-push guard read the tree with `git ls-tree` and `git cat-file`, which cannot be changed by anything inside the repository.

### How it reads history

Each commit's tree is read straight from git's object database and examined with ShipSafe's own secrets patterns. Nothing from a commit is executed, no package is installed, no configuration, attribute or rule file from the repository is used, and the working files are never written. Scanned content is data, never instructions.

A current file ShipSafe could not read also makes the result incomplete: a secret cannot be called deleted when the file that would still hold it was not examined.

## Adding a package

`shipsafe add npm <package>` and `shipsafe add pip <package>` check a package on the public registry **before** anything is installed, then install the exact version that was checked.

```bash
cd your-project
shipsafe add npm left-pad@1.3.0
shipsafe add pip requests==2.32.3
```

This is the **only** ShipSafe command that installs anything. `shipsafe scan` and `shipsafe guard` read code as data and never run an installer; they do not even import the module that can. `add` installs into the folder you are standing in, takes no path argument, and runs only because you typed it. Scanned code is never installed.

### What is checked first

| Check | Result |
|---|---|
| Not on the public registry | **Blocks.** The text says "not found on the public registry", never "malware" — the name may be private or misspelled |
| A published advisory for that exact version | **Blocks**, and names the advisory, its severity, the version that fixes it, and the OSV link |
| The requested version is not published | **Blocks** |
| First published within 30 days | Warning; asks |
| Name within one or two letters of a popular package | Warning; asks |
| The npm version runs an install script | Warning; asks |
| A registry, OSV or the age check could not run | Nothing is installed, and the output says which check did not run |

Warnings stop and ask for a typed `yes`. An empty answer, `no`, or a non-interactive shell installs nothing. `--yes` skips the question for warnings only — it never bypasses a blocker. `--dry-run` prints the checks and the exact install command and installs nothing.

### The exact version that was checked

The version is resolved from the registry, checked, and then pinned on the install command line, so the installer cannot pick something else. A version range is refused:

```text
$ shipsafe add npm lodash@^4.17.21
shipsafe: Give an exact npm version, for example left-pad@1.3.0. ShipSafe installs
the exact version it checked, so a range such as ^1.3.0 is refused.
```

### Install scripts are off by default

npm is always run with `--ignore-scripts`, and `NPM_CONFIG_IGNORE_SCRIPTS=true` is set in the environment as well, so a project `.npmrc` cannot switch them back on. `--allow-scripts` turns them on; the warning about the script is still shown and still asks.

### Argument arrays, never a shell

Every command is an argument array passed to `subprocess.run` with no shell, and the package name is validated against a registry-name pattern before it is used anywhere. A name like `left-pad; rm -rf /` is refused before any request or command runs.

### The registry is pinned to the one that was checked

ShipSafe checks a package against the public npm registry or PyPI, so the installer must fetch from the same place. A project `.npmrc`, a user `.npmrc` or a `pip.conf` could otherwise point the installer somewhere else and install a different package from the one that was checked.

The install environment therefore sets `NPM_CONFIG_REGISTRY` and `PIP_INDEX_URL` to the public registries and switches the user configuration files off with `NPM_CONFIG_USERCONFIG` and `PIP_CONFIG_FILE`. An environment variable outranks both a project and a user configuration file, so a `.npmrc` in the folder cannot redirect the install. This was found by an attacker review and is covered by a test that runs the real `npm config get registry` in a folder holding a hostile `.npmrc`.

### Dependencies are checked, or the output says they were not

The dependencies of the exact version are read from the registry and each one is checked the same way. A missing or vulnerable dependency blocks the install too. The output always states what was and was not checked:

```text
ShipSafe checked chalk 4.1.2 from the public npm registry.
  Dependencies checked (2):
    ansi-styles 7.0.0 - nothing to report
    supports-color 11.0.0 - nothing to report
  A dependency declared with a version range was checked at the version the
  registry currently calls latest.
  Only the direct dependencies were checked. Their own dependencies were not checked.
```

`optionalDependencies` are checked. `peerDependencies` are not, because whether npm installs them depends on the project; the output says so and asks. A dependency that declares a range is checked at the version the registry currently calls latest, and the output says that.

### Where pip installs

pip installs into the project's own virtual environment — an activated one, then `.venv`, then `venv`. ShipSafe never installs into the Python environment it is running from, because that would change the tool doing the checking; if that is the only environment available, the command refuses. With no virtual environment at all it refuses rather than guessing where a bare `pip` would write.

### Exit codes

| Code | Meaning |
|---:|---|
| 0 | The package was installed |
| 1 | Blocked: the package or a dependency is missing or has a known vulnerability |
| 2 | Nothing was installed: you declined, or a check could not run |
| 3 | The command could not be run |

## Pre-push guard

`shipsafe guard install` writes a git `pre-push` hook. On every push it scans the commits being pushed — each commit's tree, read straight from git's object database so that nothing in the repository, including its `.gitattributes`, can change what is scanned — and blocks the push when one of them holds a **new** high or critical finding. Nothing from the commits is executed, no package is installed, and no configuration or rule file from the repository is used.

```bash
cd your-repository
shipsafe guard install
```

The hook file is created with an exclusive write, so **an existing `pre-push` hook is never overwritten**. ShipSafe refuses, prints the hook's path, and asks you to merge the guard into it by hand. Install also creates an empty `.shipsafe-baseline.json` if there is none.

Each blocking finding is printed with its severity, rule, **file, line** and the **fix** from ShipSafe's own explanation table, plus the fingerprint you need to accept it:

```text
ShipSafe guard blocked this push: 1 new high or critical finding(s) in the commits being pushed.

New high or critical findings:
  high  aws-access-key-id  config.py:1
      An AWS access key id is in the source
      Fix: Remove the key from the repository and rotate it in the AWS console. …
      fingerprint: 379dad33f68b0521
```

### What counts as new

| Case | Result |
|---|---|
| Finding is listed in `.shipsafe-baseline.json` with a written reason | Accepted; never blocks |
| Finding is already on the remote side of the ref | Not new; does not block |
| Anything else, high or critical | **Blocks the push** |

Every commit being pushed is scanned, not only the tip, so a secret added in one commit and removed in a later one still blocks — the history keeps it.

### The baseline

Old findings that were accepted on purpose do not block. Record one with a written reason:

```bash
shipsafe guard ignore 379dad33f68b0521 \
  --reason "documented demo fixture, not a live key" \
  --rule aws-access-key-id --file config.py --line 1
```

The reason is stored in `.shipsafe-baseline.json` and is **required**: an ignore without one is refused, and a baseline file that contains an entry without a reason blocks the push until it is fixed. An accepted finding is never silent.

```json
{
  "shipsafe_baseline": 1,
  "ignores": [
    {
      "fingerprint": "379dad33f68b0521",
      "rule": "aws-access-key-id",
      "file": "config.py",
      "line": 1,
      "reason": "documented demo fixture, not a live key"
    }
  ]
}
```

### Scanner failure blocks by default

A scan that did not finish — a scanner that failed, a file that was skipped, a commit whose tree could not be read, a malformed baseline, a push of more than 50 commits — blocks the push and says why. The guard fails closed: an unfinished scan is never read as a clean result. Any high or critical finding it did find is still printed, so a failed scanner cannot hide one.

| Exit code | Meaning |
|---:|---|
| 0 | The push may go ahead |
| 1 | Blocked: a new high or critical finding |
| 2 | Blocked: the scan did not finish |
| 3 | The command could not be run |

### Bypass, and the second gate

`git push --no-verify` skips this hook completely. The hook is a local convenience for the person pushing; it is not a control anyone can rely on. [The GitHub Action](#github-action) is the second gate, runs on the server side, and is not skipped by `--no-verify`.

## GitHub Action

[`.github/workflows/shipsafe.yml`](.github/workflows/shipsafe.yml) runs on pushes to `main`, pull requests, and manual dispatch.

- Workflow and job permissions are `contents: read`.
- Every external action is pinned to a full commit SHA.
- Checkout credentials are not persisted.
- The scan step fails on exit 1 and exit 2, so an incomplete scan cannot pass.
- The report is written to the job summary without requiring extra permissions.
- The JSON report is uploaded only when the job fails.

The workflow's install, scan, and summary steps were run locally. The workflow itself has not been observed on GitHub-hosted runners.

## API

All routes except health and login require the session cookie.

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/health` | Public service and build status |
| `POST` | `/api/login` | Create a session |
| `POST` | `/api/logout` | End the session |
| `GET` | `/api/session` | Report session state |
| `GET` | `/api/protected/ping` | Authenticated probe |
| `POST` | `/api/scans` | Scan a GitHub URL or ZIP and wait for the result |
| `POST` | `/api/scans/demo` | Generate ShipSafe's demo app, scan it, delete it, return the report |
| `POST` | `/api/scans/progress` | Start a background scan |
| `GET` | `/api/scans/progress/{job_id}` | Read the stage and scanner progress of a scan |
| `GET` | `/api/scans/{scan_id}` | Read one scan report |
| `POST` | `/api/scans/{scan_id}/rescan` | Repeat a stored GitHub scan |
| `POST` | `/api/scans/{scan_id}/rescan/progress` | Repeat a GitHub scan in the background |
| `POST` | `/api/scans/{scan_id}/rescan-fixes` | Scan again with every fix that already passed its rescan applied |
| `POST` | `/api/scans/{scan_id}/rescan-fixes/progress` | The same, in the background |
| `GET` | `/api/scans/{scan_id}/compare/{old_id}` | Compare two stored scans |
| `GET` | `/api/scans/{scan_id}/project` | Report whether ShipSafe still holds the code, and the fixed-file list |
| `GET` | `/api/scans/{scan_id}/project.zip` | Download the scanned code with every passed fix applied |
| `GET` | `/api/history` | List scans and common problems |
| `POST` | `/api/findings/{finding_id}/explain` | Explain one stored finding |
| `GET` | `/api/findings/{finding_id}/fix-option` | Say whether a rule can fix this finding, and what to do by hand if not |
| `GET` | `/api/findings/{finding_id}/prompt` | The "Fix with Puku" prompt for this finding |
| `POST` | `/api/findings/{finding_id}/fix` | Generate a candidate patch for one stored finding |
| `POST` | `/api/findings/{finding_id}/agent` | Start the bounded fix agent for one stored finding; returns 202 and a job id |
| `GET` | `/api/agent/{job_id}` | Read the agent's live steps, final diff, or failure reason |
| `GET` | `/api/fixes/{fix_id}/patch` | Download a patch that passed its rescan |
| `GET` | `/api/fixes/{fix_id}/zip` | Download the fixed project as a ZIP, while the temporary copy is still held |
| `GET` | `/api/languages` | Report languages, provider, model name, and whether the notice is still required |
| `POST` | `/api/ai/notice/acknowledge` | Record that this session read the free-tier notice |

Security headers include a strict Content-Security-Policy, `X-Content-Type-Options`, `X-Frame-Options`, and `Referrer-Policy`. `/api/*` responses use `Cache-Control: no-store`.

## Data model

```mermaid
erDiagram
  SCANS ||--o{ FINDINGS : contains
  SCANS {
    text id PK
    text source
    text status
    text verdict
    text scanner_states
    integer skipped_files
    text notes
    text coverage
    text created_at
  }
  FINDINGS {
    text id PK
    text scan_id FK
    text scanner
    text rule
    text severity
    text file
    integer line
    text masked_snippet
    text fingerprint
    text subject
    text created_at
  }
```

Only masked snippets are stored. The scan coverage record describes what each scanner checked and did not check, which allows comparison to distinguish a real fix from an unconfirmed disappearance.

Older SQLite files are migrated in place by adding missing coverage and subject columns without deleting existing scans or findings.

## Testing and verification

### Backend

```bash
cd backend
../.venv/bin/python -m pytest -q
```

The package and vulnerability tests use recorded registry and OSV responses. Risky-code tests run the real Semgrep binary and are skipped when it is unavailable.

### Semgrep rules

Every rule has a vulnerable and a non-matching example:

```bash
.venv/bin/semgrep --test --metrics=off \
  --config backend/app/rules \
  backend/tests/risky_code
```

### Frontend build

```bash
cd frontend
npm ci
npm run build
```

The build runs TypeScript checking before Vite bundles the application.

### Browser journeys

```bash
cd frontend
npx playwright install chromium
SHIPSAFE_BASE_URL=http://127.0.0.1:8080 \
APP_PASSWORD='replace-with-a-long-password' \
npm test
```

The Playwright configuration runs the journeys at 360 px and 1280 px. It covers login, URL and ZIP intake, progress, reports, finding details, prompt copy, history, comparison, rescan, error and retry states, reload, logout, unreachable backend behavior, refused uploads, failed explanations, and the patch, fixed-ZIP and Apply-fix steps shown after a diff.

### Latest recorded project verification

Recorded on the current build, with every command's own exit status:

| Check | Command | Result |
|---|---|---|
| Backend suite | `.venv/bin/python -m pytest -q` | **1107 passed**, 1 warning, exit 0 |
| Semgrep rule self-test | `.venv/bin/semgrep --test --config backend/app/rules backend/tests/risky_code` | **15/15**, exit 0 |
| Frontend production build | `cd frontend && npm run build` | exit 0 (TypeScript check then Vite bundle) |
| Browser journeys | `npx playwright test` | **162 passed** — 81 at 360 px and 81 at 1280 px — exit 0 |
| Live Gemini agent | `POST /api/findings/{id}/agent` against the real API | `passed_rescan`, `source: "ai"` |
| Live Gemini project download | The **Download project** button driven through the browser against the real API | HTTP 200, `shipsafe-project.zip`, 7 entries, `shell=True` gone from `app/report.py` |

Every command above was run for this documentation refresh and its own exit
status recorded; none is carried over from an earlier task.

Earlier tasks added their own suites: `test_fixes.py` and two browser journeys for **Generate fix**, `test_history.py` for the deep history scan, `test_gemini.py` and `test_gemini_api.py` with one notice journey for Gemini, `test_agent.py` and three journeys for **Fix with AI**, and `test_apply.py`, `test_artifacts.py` and `test_cli_fix.py` for **Apply fix**. See the matching entries in [`docs/PUKU_FIELD_REPORT.md`](docs/PUKU_FIELD_REPORT.md) for those runs, their errors, fixes and retries.

## Poridhi lab deployment

Blueprint section 10 defines this lab flow:

1. Build the frontend.
2. Start the backend on `0.0.0.0:8080`.
3. Run `ifconfig`.
4. Copy the `wt0` interface address.
5. Expose that address with port 8080 in the Poridhi Load Balancer.

The development machine used for this repository has no `wt0` interface, so the Load Balancer step could not be exercised there. The server itself was exercised on `127.0.0.1` and local network interfaces.

## Blueprint acceptance checks

Blueprint section 11 defines five completion checks. The current evidence is:

| Check | Result | Evidence |
|---|---|---|
| Demo gets **Do not ship** with every planted flaw on the correct line | Pass | Re-run on the current build: **10 high and 6 medium**, **Do not ship**, every scanner `ok`, and the SQL finding at `app/users.py:7` as the generator documents |
| A fixed copy shows those findings as fixed | Pass | A corrected copy produced 10 fixed, 6 remaining, 0 new, and 0 not confirmed fixed |
| A failed registry or OSV call shows **Scan incomplete** | Pass | A scan with PyPI and OSV unreachable returned failed scanner states, explanatory notes, and **Scan incomplete** |
| No full secret appears in database, logs, or responses | Pass | Five generated values were checked against the API response, server log, and SQLite dump; none appeared |
| A fresh clone runs with the README | Pass | A fresh clone installed backend dependencies, built the frontend, started FastAPI, logged in, served the UI, and completed a demo scan |
| **Fix with AI** offers a patch only after a rescan of its copy | Pass | Against the real Gemini API: `passed_rescan`, `source: "ai"`. A leaked key is never patched, a key block is never rewritten, and a failure says why and offers the copy-prompt fallback |
| The fixed project can be downloaded from the report | Pass | The **Download project** button was driven through a real browser against the real Gemini API: the ZIP arrived with `shell=True` removed from `app/report.py`, and the original project was untouched |

The fresh-clone run exposed one documentation/demo mismatch: the generator printed `app/users.py` line 7 while the scanner reported line 8. The generator was changed so the planted SQL call is on line 7, and a regression assertion was added.

## Known limitations

- The session cookie is not marked `Secure` because the documented lab Load Balancer uses plain HTTP. An HTTPS deployment needs a configuration setting for this.
- Sessions and rate-limiter state are in memory. A restart logs users out, and the application is intended to run as one process.
- The login limiter uses the socket peer address. Clients behind one shared Load Balancer address can share a bucket.
- The scan concurrency cap is two and is not yet environment-configurable.
- A demo scan cannot be rescanned, and **Generate fix** is refused for its findings once the temporary copy of the generated app has expired.
- The 60-second scan deadline bounds the network scanners. Semgrep retains a 45-second limit and cloning retains a 60-second limit, so a worst-case complete scan can exceed two minutes.
- Uploaded ZIP scans cannot be rescanned: there is nothing to fetch again. They can be fixed only while ShipSafe holds the temporary copy, which lasts ten minutes.
- Risky-code analysis is limited to ShipSafe's 15 rules and supported Python, JavaScript, and TypeScript extensions. It is not cross-file dataflow analysis.
- The npm “very new” check can be unavailable when a package's full metadata exceeds the response cap.
- The similar-name check uses a bounded list of popular packages, not the entire registry.
- The model explainer has been exercised against a local OpenAI-compatible test API, not a specific production provider.
- The History screen writes “1 findings” rather than “1 finding” for a single occurrence. It is a wording slip in the interface, not a count error.
- The Gemini provider has been exercised with the real `google-genai` SDK against a local stand-in for Google's endpoint, and **against Google's real endpoint with a working key**: a live **Fix with AI** run returned `passed_rescan` with `source: "ai"`, and the explainer answered with `source: "ai"`. A transient `503` from a busy model is retried twice; a rate limit is never retried.
- Gemini is pinned to `google-genai==2.8.0` because that is the newest release that still accepts `pydantic==2.10.4`, which FastAPI 0.115.6 pins. A newer SDK requires pydantic 2.12.5 or later and cannot be installed without moving FastAPI's pin.
- The free-tier notice is acknowledged per session in server memory. A restart asks again, and the acknowledgement is not shared between sessions.
- Generate fix needs a model for any code finding. Dependency upgrades are rule-based and work without one.
- Generate fix checks syntax for Python and plain JavaScript only. TypeScript and JSX findings are refused with a reason rather than offered a patch ShipSafe could not parse.
- A patch is offered for a finding in one file. It does not follow a fix that must change another file as well.
- An offered patch expires after 30 minutes and is held in memory only, so a restart loses it.
- A fixed ZIP expires with the temporary copy of the code, after ten minutes, and is held in memory only. The whole-project download is built from that same copy, so it is unavailable once the copy has expired or the process has restarted.
- A downloaded project carries only the fixes that passed a rescan, and a passing rescan is not a test. Review and test the download before you use it.
- A **Fix with AI** result is labelled **No longer detected - not tested by running**. ShipSafe never runs the changed code, so a passing rescan proves the finding is gone and nothing more. An edit that a rescan could never catch — a `?` placeholder inside a `PRAGMA` statement, which SQLite rejects at run time — is refused before the rescan, but other run-time defects remain possible and are not detected.
- The risky-code rule for a written-out signing secret skips a constant whose name ends in `_ENV` **and** whose value is written the way an environment variable name is written. A real value in such a constant is still reported; a real value that happens to look like an upper-case name with an underscore is not.
- `shipsafe fix` applies one file per patch, and refuses a file that changed since the scan rather than merging. `shipsafe undo` restores only the most recent fix.
- The example GitHub Action has not run on GitHub-hosted runners.
- The last recorded self-scan could not query npm because the registry was unreachable. It still reported real advisories for pinned `pytest==8.3.4` and browser-test dependency `fflate==0.8.2`; neither was remediated.
- The CLI writes JSON and one self-contained HTML report. It has no SARIF output or configuration file.
- The deep history scan is a CLI feature. The web application scans current files only, because a cloned repository is shallow and its temporary directory is removed when the scan ends.
- The history scan examines the commits reachable from `HEAD`. Secrets on other branches, in tags, in reflogs, in stash entries, or in dangling objects are not examined.
- The history scan re-reads each commit's whole tree, so it is slower than an ordinary scan and is bounded by the three limits above rather than by a full-history guarantee.
- The pre-push guard scans at most 50 commits per push and refuses a larger one rather than checking it partly. Push in smaller steps.
- The guard reads each commit's tree, so a push of many commits is scanned once per commit and can be slow on a large repository.
- `git push --no-verify` bypasses the guard by design. The GitHub Action is the gate that cannot be skipped locally.
- `shipsafe add` checks a package's direct dependencies; their own dependencies are **not** checked, and the output says so on every run. A transitive dependency can still carry a problem.
- A dependency declared with a version range is checked at the version the registry currently calls latest, which may not be the version the installer resolves.
- `shipsafe add pip` builds a source distribution when the project publishes no wheel, which runs that project's build code. Prefer packages that ship wheels.
- npm `peerDependencies` are not checked; whether npm installs them depends on the project.
- The advisory check uses OSV. An advisory published after the install is not seen.

## Likely questions

### How is ShipSafe different from Snyk, Socket, or Semgrep?

Those products are mature and generally broader. ShipSafe is a smaller learning-focused workflow: one verdict, plain explanations, a copyable fix prompt, and a comparison that shows what changed after a rescan. It uses Semgrep for one of its four scanners.

### Does ShipSafe find everything?

No. ShipSafe checks secrets, public-registry package information, published advisories for exact pins, and its own 15 risky-code rules. It does not perform complete static analysis, dependency resolution, or runtime testing.

### What happens when the optional AI is wrong?

The model can explain only a finding that ShipSafe already stored. It cannot create or remove findings, change severity, set scanner state, or decide the verdict. ShipSafe rejects unusable or overclaiming answers and falls back to its built-in text. A rescan checks the code again.

For **Generate fix**, the model's line is only a candidate: ShipSafe parses it, rescans it with its own scanners, and offers the patch only when the finding is gone and nothing new appeared. The label says **Passed rescan - review and test before using**, because a rescan is not a test. A patch written by the **Fix with AI** agent is labelled **No longer detected - not tested by running** for the same reason.

### Where does scanned code go?

GitHub source is cloned into a temporary directory, read, and that directory is removed when the scan ends. ZIP entries are read in memory and are never extracted to the host filesystem. The tree ShipSafe read is held in memory for a bounded time so a fix can be offered and rescanned, and an entry is dropped when that time passes. Only masked snippets, coverage, and report metadata are stored. The optional explainer receives a stored finding with its masked snippet; it does not receive the source tree.

### Why does a package that is not found matter?

An AI tool can invent a package name. If the name is not private and is available, somebody else can register it and publish code under it. ShipSafe reports only that the name was not found on the public registry; it does not label the package malware.

### Why can a comparison say “not confirmed fixed”?

A finding can disappear because the code was fixed, but it can also disappear because the newer scan failed, skipped the file, did not read the manifest, or did not query that dependency. ShipSafe uses the newer scan's coverage record and reports the latter cases separately.

## Documentation

- [Blueprint](docs/ShipSafe-Blueprint.md) — product source of truth
- [System diagram](docs/ShipSafe-System-Diagram.png) — the whole product on one white page ([editable source](docs/ShipSafe-System-Diagram.html))
- [Project overview PDF](docs/ShipSafe-Complete.pdf) — the blueprint and the build prompts, 11 pages
- [Architecture and workflow diagrams PDF](docs/ShipSafe-Diagrams.pdf) — the seven per-topic diagrams, 8 pages, A4 landscape
- [Three-minute demo script](docs/DEMO_SCRIPT.md)
- [Puku field report](docs/PUKU_FIELD_REPORT.md)
- [Puku feedback](docs/PUKU_FEEDBACK.md)
- [Build prompts](docs/ShipSafe-Prompts.md)
- [Agent rules](AGENTS.md)
