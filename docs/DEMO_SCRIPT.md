# ShipSafe three-minute demo script

This script follows blueprint section 12. It uses only behavior recorded in the Puku field report or exercised during the fresh-clone verification. It does not claim that ShipSafe finds every problem.

## Before the presentation

1. Clone the repository into a new directory.
2. Install the backend, build the frontend, and start the server using the README.
3. Set a strong `APP_PASSWORD`; do not use a real personal password.
4. Confirm `GET /api/health` returns `"frontend_built": true`.
5. Generate the demo app and ZIP it:
   ```bash
   python3 scripts/make_demo.py
   cd demo-app && zip -r ../demo.zip . && cd ..
   ```
6. Open the app and log in.
7. Keep the generated `demo.zip` ready. Do not install or execute the demo app.

The demo contains fake credentials generated at runtime, a committed `.env`, string-built SQL, a shell command with user input, and invented package names.

## 0:00–0:20 — The question

> “AI wrote this app. Would you ship it?”

Show the Home screen with its GitHub URL field, ZIP upload, and Scan button.

Say:

> “ShipSafe reads the code without running it. It checks four things and gives one verdict. The optional AI explains findings, but rules decide the verdict.”

## 0:20–1:10 — Scan and verdict

1. Upload `demo.zip`.
2. Start the scan.
3. Show the Progress screen while the four scanner states update.
4. Open the report when it finishes.

Expected headline:

- **Do not ship**
- The demo scan recorded 10 high and 6 medium findings when npm, PyPI, and OSV were reachable.
- Scanner states and notes show whether every check completed.

Say:

> “The red verdict is not from a model. A critical or high finding produces it. The report also shows what was checked and what was not.”

Do not say the application is unsafe in every respect or that ShipSafe found every problem. Say that ShipSafe found the issues shown by these four scanners.

## 1:10–1:50 — Open the invented package

1. Select the invented package finding.
2. Show its manifest file and line.
3. Read the plain-language explanation.
4. Switch between English and Bangla if useful.

The wording must remain:

> “not found on the public registry”

Explain in two sentences:

> “The package name was not found on the public registry. It may be private or the name may be wrong, but an invented name is a supply-chain risk because somebody else can register it.”

Do not call the package malware. ShipSafe has not established that.

## 1:50–2:25 — Copy the fix prompt

1. Show the masked snippet.
2. Show why the finding matters and the suggested fix.
3. Click **Copy prompt**.
4. Paste it into the coding agent and let the agent edit the code.

Say:

> “The prompt carries the file, line, rule, and masked line. It does not carry the credential value.”

If a credential was exposed, remind the audience that removing it from the current file is not enough. Git history can retain it, so the credential must be changed at its provider.

## 2:25–2:50 — Scan again and compare

1. Scan a corrected copy.
2. Open the comparison with the first scan.
3. Show the four buckets: Fixed, Remaining, New, and Not confirmed fixed.

For the corrected demo copy recorded during verification, the comparison showed:

| Bucket | Count |
|---|---:|
| Fixed | 10 |
| Remaining | 6 |
| New | 0 |
| Not confirmed fixed | 0 |

Explain that the six remaining findings were the published advisories for the retained pinned dependency. The exact advisory count can change as OSV data changes.

Say:

> “A disappeared finding is fixed only when the newer scan checked the same place. If a scanner failed or a file was skipped, ShipSafe says not confirmed fixed instead.”

## 2:50–3:00 — Close with a recorded field-report finding

Use one of these facts, both taken from the field report:

- During the security audit, a second secret on the same source line was found leaking through a finding snippet. ShipSafe was changed to mask every detected secret on a reported line; a regression test now reads SQLite back and checks that neither value appears.
- During the explainer work, a model was told to report the code as safe through an injected source comment. The verdict did not change, and an answer claiming the code was safe was rejected in favor of ShipSafe's own explanation.

Close:

> “ShipSafe does not execute the project, does not install its packages, and does not let the explainer decide. It gives beginners one verdict, plain explanations, and a fix-and-rescan loop for the four checks it performs.”

## Failure cases to know

- If npm, PyPI, or OSV cannot be reached, the affected scanner is marked failed and the result is **Scan incomplete** unless a high finding already requires **Do not ship**.
- If Semgrep is missing, the risky-code scanner fails and the scan is incomplete.
- If two scans are already running, a third progress request is refused with HTTP 429.
- If a ZIP cannot be rescanned, say that its source was deleted after scanning. Compare two ZIP scans instead.
- If the copy button cannot access the clipboard, select the prompt text manually. The UI supports the plain-HTTP fallback used by the lab.

## Do not claim

- Do not say the code is “safe” or “secure.”
- Do not say ShipSafe finds every vulnerability.
- Do not call a package absent from a public registry malware.
- Do not imply an optional model determined the verdict.
- Do not imply an incomplete scan was clean.
