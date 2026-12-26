# ShipSafe
**AI writes the code. ShipSafe checks it before you ship it.**

## 1. Problem
More people build software with AI tools and accept code without reading all of it. That code can contain a leaked password, an unsafe pattern, or a package name the AI invented. Attackers can register invented names and publish malware under them ("slopsquatting").

- About 20% of samples in a USENIX Security 2025 study referenced packages that did not exist (as summarised by the Cloud Security Alliance): https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-generated-code-vulnerability-surge-2026/
- A 2026 re-test of five newer models still reported 4.62% to 6.10%: https://codex.danielvaughan.com/2026/06/16/slopsquatting-hallucinated-packages-codex-cli-supply-chain-defence-pretooluse-hooks-lockfile-discipline/

Check the original papers before quoting numbers to judges.

## 2. Solution in three steps
| Step | What the user sees |
|---|---|
| 1. Find | Paste a GitHub URL or upload a ZIP |
| 2. Explain | A verdict, then each problem in plain words with a fix |
| 3. Prove | Scan again and see what was fixed, what remains and what is new |

**Users:** students, beginner developers, small teams, and Poridhi learners using Puku.

## 3. Scanners
| Scanner | Finds | How |
|---|---|---|
| Secrets | API keys, tokens, passwords, private keys, committed .env | Patterns plus randomness check; values always masked |
| Packages | Not found on the public registry, very new, name close to a popular package, install scripts | npm and PyPI registry lookups of package.json and requirements.txt |
| Known vulnerabilities | Published advisories for pinned versions | OSV API (https://api.osv.dev) |
| Risky code | SQL built from strings, eval, shell=True, unsafe HTML, TLS checks off, open CORS, hard-coded signing secret | Semgrep with our own small rule set, for Python and JavaScript/TypeScript |

A package "not found" may be private. Say "not found on the public registry", not "malware". "Very new" and "similar name" are warnings only.

## 4. Verdict
| Verdict | Rule |
|---|---|
| Do not ship | Any critical or high finding |
| Review before shipping | Only medium or low findings |
| No known issues found | All scanners finished with no findings |
| Scan incomplete | A scanner failed or files were skipped, with no high finding |

Never say "safe" or "secure". A clean scan only covers what ShipSafe checks.

## 5. Where AI is used
- Explains a finding in simple English or Bangla and suggests a code change.
- Produces a "Fix with Puku" prompt. This works even without any AI API.
- Writes the one-line change behind **Generate fix** for a code finding. A
  dependency upgrade is decided by a rule and never by a model.
- Drives the small agent behind **Fix with AI**, which tries to remove one
  finding on a copy with three tools only: read a file in the project, propose
  an edit, and run the ShipSafe scan.
- The AI **never** decides the verdict and never changes findings.
- Secrets are masked before anything is sent. Code is treated as data, never as instructions.
- **Gemini is one supported provider**, through Google's official `google-genai`
  SDK. It is set with `GEMINI_API_KEY` and `GEMINI_MODEL` in `.env`, read by the
  server only: never in the browser, never in a log, never in git. The model
  must support function calling, and the answer is asked for as one forced
  function call, so its shape is checked by the API rather than guessed. The
  default is the free-tier model named in Google's own model documentation; the
  model names are read from that documentation, not from memory.
- A rate limit, a timeout and an unusable reply each produce their own plain
  message, and ShipSafe's own text is shown instead. Scanning never needs a
  key and works with no model configured at all.
- **Free-tier notice before first use.** On the free tier Google may use
  submitted content to improve its products and human reviewers may read and
  annotate it. ShipSafe therefore shows a notice before the first Gemini
  request and sends nothing until the reader acknowledges it. Private or
  customer code must not be sent.
- Any compatible model API can also be set with AI_BASE_URL, AI_API_KEY and
  AI_MODEL. Without either, built-in explanations are shown. Ask Poridhi
  whether they provide an API for Puku models.

**Generate fix.** The Finding screen offers a candidate patch for one finding.
The repository is re-read from the same validated source the scan came from, the
change is applied to a temporary copy of one file, the copy is parsed and never
run, and the copy is discarded afterwards. The original is never edited. A
dependency upgrade rewrites the manifest line to the first published version the
advisory service reports no advisory for; a package finding that no rule can
decide is refused. A code finding asks the configured model for a replacement
for one line, with the surrounding lines masked; a line that holds a secret is
refused outright, and so is a patch that would carry a secret. The unchanged
tree and the copy are both rescanned, and the diff is offered as a downloadable
patch only when the finding is gone, no new finding appeared, and both scans
finished completely. A patch that passes is labelled "Passed rescan - review and
test before using", never "safe". A secret finding is rewritten by ShipSafe's
own rule instead of a model, so nothing is sent anywhere; a private key block is
never rewritten. "Fix with Puku" stays as the fallback.

**Fix with AI.** Every finding carries a **Fix with AI** button, on the report
and on the Finding screen. It runs a small agent on ShipSafe's own copy of the
scanned tree:

- its only tools are `read_file` (one file of the copy, masked), `propose_edit`
  (replace a line range in one file) and `run_scan` (ShipSafe's own four
  scanners). It has no shell tool, no network tool, and nothing that runs or
  installs the scanned project;
- it makes at most 3 attempts per finding, with at most 8 tool calls and one
  120-second limit checked before every model call and every scan;
- secrets are masked before any model call, and file contents are data, never
  instructions;
- an edit outside the project, or to ShipSafe rules, ignore lists, CI files and
  `.env`, is refused; so is an edit that deletes a whole function, class or
  feature, or that adds a suppression comment such as `nosemgrep` or `noqa`, or
  that puts a `?` placeholder inside a `PRAGMA` statement, which SQLite rejects
  when the statement runs and a rescan could never catch;
- success means the finding is gone, the file still parses, and no new finding
  appeared, all proven by a rescan of the copy. The original is never edited;
- a finding that is a leaked key is never edited: the reader is told to change
  the key at its provider;
- a fix that already passed its rescan is reused, so pressing the button again
  costs no model call;
- every step is shown as it happens, the final diff is shown with the label
  "No longer detected - not tested by running", and a failure says so and
  offers the copy-prompt fallback.

## 6. Screens
| Screen | Content |
|---|---|
| Home | One input box, a ZIP upload and a Scan button |
| Progress | The four scanners ticking off live |
| Report | Large verdict, counts, findings worst first |
| Finding | File and line, masked snippet, why it matters, fix, Fix with AI, Generate fix, copy Puku prompt |
| Compare | Fixed, remaining, new, not confirmed fixed |
| History | Past scans and most common problems |

The Report screen always carries a **Your project** panel with a **Download
project** button, so the reader can take the scanned code away at any time.

**Design:** dark navy #0B1220, panels #131D31, text #EAF0FA, accent #4F9CF9, red #F0616D, amber #F2B84B, green #46C08A. Large type, lots of space, icons plus words. Works on a phone.

## 7. Architecture
```
Browser / CLI / GitHub Action
          |
   FastAPI on 0.0.0.0:8080  (also serves the React app)
          |
   fetch code -> 4 scanners -> findings -> verdict
                                  |-> AI explainer (optional)
                                  |     Gemini via google-genai, or
                                  |     any OpenAI-compatible model API
          |
        SQLite
```
| Part | Choice |
|---|---|
| Frontend | React, TypeScript, Vite, Tailwind |
| Backend | Python, FastAPI, Pydantic |
| Scanners | Python modules, Semgrep |
| Database | SQLite |
| Tests | pytest, Playwright |

**Pre-push guard (local gate).** `shipsafe guard install` writes a git
`pre-push` hook. It scans the tree of every commit being pushed with the same
four scanners and blocks the push on a new high or critical finding, printing
the file, line and fix. A finding already on the remote side of the ref is not
new, and a finding listed in `.shipsafe-baseline.json` with a written reason is
accepted and never blocks; an ignore without a reason is refused. A scan that
did not finish - a failed scanner, a skipped file, an unreadable tree - blocks
the push, so an unfinished scan is never a clean result. An existing hook is
never overwritten. `git push --no-verify` bypasses the hook, so the GitHub
Action is the second gate and is not skipped by it.

**Reading a commit's tree.** The guard and the history scan read a commit's
tree straight from git's object database: `git ls-tree` lists the entries and
`git cat-file` reads their content. `git archive` is deliberately not used,
because it honours the repository's own `.gitattributes`, so a file marked
`export-ignore` would be left out of the archive and could be pushed without
being scanned. Nothing in the repository can change what is read this way, and
the same intake limits - file count, file size, total size - apply.

**Package install guard.** `shipsafe add npm <package>` and `shipsafe add pip
<package>` are the only commands that install anything, and only into the
folder the user is standing in, only because the user typed them. Nothing that
ShipSafe scans is ever installed, and `scan` and `guard` never run an
installer. Before installing, the command checks on the public registry that
the package exists, how old it is, how close the name is to a popular package,
whether a published advisory applies to that exact version, and whether an npm
version runs an install script. A missing package, a version that is not
published, and any advisory block the install. Age, name similarity and install
scripts are warnings that stop for a typed confirmation. A check that could not
run installs nothing. The version that was checked is the version that is
installed, so a version range is refused. Commands are argument arrays with no
shell, and npm install scripts are disabled unless the user asks for them. The
installer is pinned to the public registry ShipSafe checked against, so a
project `.npmrc`, a user `.npmrc` or a `pip.conf` cannot make it fetch from
somewhere else. The direct dependencies of the version are checked the same
way; anything not checked is named in the output, never left silent.

```
shipsafe/
  backend/app/  main.py fetch.py models.py verdict.py ai.py gemini.py agent.py fixes.py db.py cli.py add.py guard.py gittree.py history.py scanners/ rules/
  backend/tests/
  frontend/src/ pages/ components/ api.ts
  scripts/make_demo.py
  docs/  AGENTS.md  README.md
```

**Data:** scans (id, source, status, verdict, created_at), findings (id, scan_id, scanner, rule, severity, file, line, masked_snippet, fingerprint).

**Retention of code:** a clone is read from a temporary directory that is deleted before the scan is stored, and a ZIP is read in memory and never written to disk. So that a fix can be offered for a ZIP or the demo app, ShipSafe keeps that tree **in memory only, for a short expiry of ten minutes, capped at ten trees**, and deletes it as soon as the expiry passes or the cap pushes it out. A fixed ZIP built from it is held the same way, for the same ten minutes, capped at five. Nothing of the code is written to disk, nothing is stored in the database, and a restart loses all of it. Only masked snippets, coverage and report metadata are persisted.

**API:** `POST /api/scans`, `GET /api/scans/{id}`, `POST /api/scans/{id}/rescan`, `POST /api/scans/{id}/rescan-fixes`, `GET /api/scans/{id}/project`, `GET /api/scans/{id}/project.zip`, `POST /api/findings/{id}/explain`, `GET /api/findings/{id}/prompt`, `GET /api/findings/{id}/fix-option`, `POST /api/findings/{id}/fix`, `POST /api/findings/{id}/agent`, `GET /api/agent/{job_id}`, `GET /api/fixes/{id}/patch`, `GET /api/fixes/{id}/zip`, `GET /api/scans/{id}/compare/{old_id}`, `GET /api/history`.

## 8. ShipSafe's own safety
- **Never run scanned code** and never install its packages.
- A generated fix is applied to a temporary copy only. ShipSafe never edits the
  scanned project, and it never runs the changed copy to check it.
- **ShipSafe never pushes to anyone's repository.** The web application offers
  a patch, a fixed ZIP, and the whole scanned project with every passed fix
  applied as downloads; the reader applies them. The project download is always
  on the report screen, is built in memory from the copy ShipSafe holds, and
  never rewrites the stored scan or the original project.
- **Applying a patch locally is a command the reader types.** `shipsafe fix`
  backs the file up, refuses a file that changed since the scan, refuses a path
  outside the folder, a symbolic link and a patch whose context does not match,
  applies the patch, and rescans. `shipsafe undo` restores the files of the most
  recent fix. The server never calls either command.
- The fix agent has three tools and no others: read a file in the project,
  propose an edit, run the ShipSafe scan. It has no shell, no network tool, and
  it never runs or installs anything from the scanned project. It works on a
  temporary copy, with at most 3 attempts per finding and a time limit.
- Accept only https://github.com URLs, or a ZIP. Block path tricks and symlinks. Limit size, file count and time.
- Do not use configuration or rule files from the scanned project.
- Mask secrets in the database, logs, API and screen.
- **A model key stays on the server.** `GEMINI_API_KEY` and `GEMINI_MODEL` are
  read from the server environment only. They are never put in the browser
  bundle, never written to a log, never returned by an API response, and never
  committed. Only the provider name and the model name are ever returned.
- **Nothing is sent to a free-tier model without a notice.** On the Gemini free
  tier Google may use submitted content to improve its products and human
  reviewers may read and annotate it. ShipSafe shows that notice before the
  first request and sends nothing until it is acknowledged, so private or
  customer code is not sent by accident. A scan never needs a model.
- Password on the web app and a rate limit, because the Load Balancer URL is public.
- A leaked secret must be **changed at its provider**. Deleting it from code is not enough, since Git history keeps it. A scan reads current files only; the optional history scan below reads commits.
- **Deep history scan (optional).** `shipsafe scan <folder> --history` walks the
  repository's commits, reads each tree as data, and reports every secret that
  the current files no longer hold. It reports the commit, the file, the line
  and the masked snippet — never the value — and tells the reader to change the
  key at its provider. The walk is bounded by three limits: commits, bytes read
  and elapsed time, with the same per-file and total-size intake limits as
  every other reader. When any limit stops the walk, or a commit's tree could
  not be read, or a current file could not be read, the history is reported as
  incomplete and the command exits 2, so a cut-off history is never read as a
  clean one. Nothing from a commit is executed and no package is installed.

## 9. Demo app
`scripts/make_demo.py` creates a small flawed app in an ignored folder: a fake password, a fake key, SQL injection, an unsafe command and an invented package name confirmed absent from the registry. Nothing is installed. Generating it keeps fake secrets out of your repository. `--with-repo` also makes it a git repository with one commit, so the demo can show a push blocked by the guard and an invented package blocked by `shipsafe add`.

## 10. Run on Poridhi lab
Build the frontend, start the backend on port 8080, run `ifconfig`, copy the **wt0** address, and expose it with port 8080 in Load Balancer.

## 11. Done when
- The demo app gets "Do not ship" with every planted flaw on the correct line.
- A fixed copy shows those findings as fixed.
- A failed registry or OSV call shows "Scan incomplete", never clean.
- No full secret appears in the database, logs or responses.
- **Fix with AI** offers a patch only after a rescan of its copy shows the finding
  gone, the file parsing and nothing new; a leaked key is never patched, and a
  failure says so and offers the copy-prompt fallback.
- A fresh clone runs with the README.

## 12. Three-minute demo
1. "AI wrote this app. Would you ship it?"
2. Scan: red **Do not ship**.
3. Open the invented package and explain the risk in two sentences.
4. Copy the Puku fix prompt and let the agent fix the code.
5. Scan again and show the comparison.
6. Show one finding from the field report about the Puku agent.

## 13. Likely questions
- **How is this different from Snyk, Socket or Semgrep?** They are mature and broader. ShipSafe gives beginners one verdict, plain explanations and a fix-and-rescan loop.
- **Does it find everything?** No. State the four things it checks.
- **What if the AI is wrong?** It only explains; rules decide, and the rescan checks.
- **Is a generated patch safe?** No such claim is made. It passed a rescan and
  still has to be reviewed and tested by a person.
- **Where does the code go?** Deleted after scanning. Only masked snippets are stored or sent to AI.