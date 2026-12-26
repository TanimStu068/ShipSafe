# Puku feedback

This document is based only on what is recorded in [`PUKU_FIELD_REPORT.md`](PUKU_FIELD_REPORT.md). It separates observed behavior from suggestions and does not claim that an upstream issue was fixed.

## What worked well

### Clear repository rules

`AGENTS.md` gave each task a consistent finish sequence: read the blueprint, make a focused change, run the relevant checks, exercise the feature, record what happened, then commit and push. The field report kept task, model, errors, fixes, retries, and limitations in one place. That made later documentation possible without reconstructing evidence from memory.

### Reproduction before repair

The Task 9 audit reproduced each suspected defect before changing code. Seven high and medium issues were reproduced and fixed, while suspected issues that did not reproduce were recorded as checked and unchanged. This prevented a fix for a bug that was never observed.

Examples:

- A second secret on one source line was confirmed in a finding snippet and in SQLite before masking was changed.
- A 2,000-dependency scan ran for about 400 seconds before the deadline was enforced; afterward it stopped at 60 seconds and returned **Scan incomplete**.
- Sixteen simultaneous scans were accepted and reached 44 threads before the concurrency cap; afterward five simultaneous requests returned two accepted and three HTTP 429 responses.
- A read-only directory survived the old cleanup before `remove_tree()` was added.
- The suspected History refetch loop did not reproduce: one `/api/history` request was observed in four seconds. It was not patched.

### The model was kept out of decisions

The explainer was designed so it can write prose for an existing finding but cannot set findings, counts, scanner states, or the verdict. The report records an injection test where source text instructed the model to call the code safe. The verdict did not change, and a model answer claiming the code was safe was rejected in favor of built-in text.

This is a strong product boundary: the model can improve readability without becoming a security authority.

### Incomplete results were treated as a first-class outcome

The report repeatedly verifies that a failed scanner, skipped file, unreadable manifest, failed registry call, timeout, or missing Semgrep produces **Scan incomplete**, not a clean result. Comparison also uses coverage to distinguish a real fix from a finding that disappeared because it was not checked.

### Verification included real execution

Across tasks, the work was not limited to unit tests:

- the backend suite grew from 36 to 1107 passing tests;
- every Semgrep rule had a vulnerable and a non-matching example, with 15/15 rule tests passing;
- the frontend production build ran TypeScript checking;
- the browser suite reached 162 passing journeys, 81 at 360 px and 81 at 1280 px;
- the CLI was installed into throwaway environments and exercised for every exit code;
- the server was exercised with curl, live scans, failed registries, ZIP refusals, rescans, and comparison;
- a live Gemini key was exercised for the explainer, for **Fix with AI**, and for the whole-project download driven through a real browser;
- API responses, logs, and SQLite were searched for full secret values.

### Errors were preserved

The field report records failed attempts rather than only the final result. Examples include malformed Semgrep YAML, a Semgrep install that upgraded FastAPI dependencies, a wrong endpoint field name in a curl request, browser locator ambiguity, an explainer rate limit that was too tight for a real report-reading session, and servers left running by earlier tasks. This makes the remaining limitations understandable.

## Friction and errors

### Blueprint gaps required local decisions

The blueprint required limits but did not provide values for upload size, source size, per-file size, file count, clone time, scan time, Semgrep time, or concurrency. ShipSafe chose its own values and documented them as local defaults. Future blueprint revisions should define operational limits or mark them as implementation-defined.

### Dependency pins conflict with Semgrep

Semgrep 1.190.0 requires dependency versions that cannot be resolved in one install with FastAPI 0.115.6's `starlette` and `pydantic` pins. The documented solution is a two-step install followed by a compatibility re-pin. This worked, but it is fragile and easy for a new contributor to miss.

The project would benefit from an isolated scanner environment or a supported dependency combination.

### Temporary server cleanup was inconsistent

Several field-report tasks record that earlier verification servers were still listening because the shell refused to stop them by PID or process name. Task 9 later stopped only the servers it started by matching their own `APP_PORT` value. A standard start-and-stop verification helper would reduce the chance of leaving stale servers or touching an unrelated process.

### Verification exit codes were sometimes obscured

Task 1 records that a pipeline caused a pytest result to be treated as inconclusive. Task 9 records a 533-passing run whose command was piped through `tail`, so that particular command did not independently establish the process exit code. Later targeted runs provided stronger evidence, but the lesson is clear: verification should preserve the command's raw exit status.

### Browser artifact references were not always inspected

The final Task 9 evidence referenced failure screenshots, an error context, and a trace archive without visual inspection. The report correctly avoids inferring image contents, but this means those artifacts did not contribute visual evidence.

### One demo line did not match its documentation

The generator documented the string-built SQL flaw at `app/users.py` line 7, while the original generated source placed the database call on line 8. The scanner correctly reported the source line; the generator's printed expectation and source construction disagreed. The current documentation task reproduced the mismatch and corrected the generated source so the flaw and documented line agree.

### The self-scan contained expected false positives and unresolved advisories

The self-scan correctly reported **Do not ship**, but its findings were dominated by test fixtures, pytest cache, and the deliberately flawed demo app. Product-source findings were reviewed as false positives involving regex constants and token generation. Real advisories for `pytest==8.3.4` and browser-test dependency `fflate==0.8.2` remained unresolved. A self-scan needs a documented triage policy so expected test fixtures do not obscure product findings.

## Suggested improvements

These are suggestions, not completed work.

1. **Make verification commands reusable.** Add documented commands that run backend tests, Semgrep rule tests, frontend build, and browser journeys while preserving each process exit code.
2. **Provide a managed test server.** Add one helper that starts ShipSafe on an available port, records the process it owns, waits for health, and stops that exact process.
3. **Isolate Semgrep dependencies.** Prefer a dedicated tool environment or a dependency set that can be installed without changing the server's `starlette` and `pydantic` versions.
4. **Add a blueprint acceptance test.** Keep the five section 11 checks as an executable evidence script, including planted line numbers, fixed-copy comparison, failed-registry behavior, secret leakage, and fresh-clone startup.
5. **Define self-scan triage.** Exclude or separately classify generated caches and deliberately flawed fixtures while retaining real product findings and advisories.
6. **Make operational limits configurable.** Move the scan concurrency cap and future HTTPS cookie policy into documented environment settings.
7. **Record visual evidence when it matters.** Inspect browser screenshots and traces before using them as evidence for layout or rendering conclusions.
8. **Keep field-report limitations linked to verification.** When a limitation remains, include the last command or observation that established it and state what would be required to close it.

## Overall assessment

The recorded process was strongest when it combined a narrow blueprint, reproduction before repair, deterministic security boundaries, and evidence from real execution. The main weaknesses were operational: dependency installation friction, temporary process management, and verification commands that sometimes hid exit status.

The repository's safety behavior is more convincing than its setup ergonomics. The highest-value follow-up is not another scanner rule; it is making installation, verification, and fresh-clone acceptance repeatable with fewer manual steps.
