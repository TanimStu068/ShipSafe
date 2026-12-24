# ShipSafe

**AI writes the code. ShipSafe checks it before you ship it.**

> Status: setup only. No scanner, backend or frontend code exists yet. See [docs/ShipSafe-Blueprint.md](docs/ShipSafe-Blueprint.md) for the plan.

## What it will do
1. **Find:** paste a GitHub URL or upload a ZIP.
2. **Explain:** one verdict, then each problem in plain words with a fix.
3. **Prove:** scan again and see what was fixed, what remains and what is new.

## Verdicts
| Verdict | Meaning |
|---|---|
| Do not ship | A critical or high finding exists |
| Review before shipping | Only medium or low findings |
| No known issues found | All checks finished with no findings |
| Scan incomplete | A check failed or files were skipped, with no high finding |

ShipSafe never says "safe" or "secure". A clean scan only covers what ShipSafe checks.

## Stack (planned)
React, TypeScript, Vite, Tailwind, Python, FastAPI, Semgrep, SQLite.

## Getting started
Nothing to run yet. The run steps are added with the first working skeleton.

## Safety
- ShipSafe reads code. It never runs it and never installs its packages.
- Keep keys and passwords in `.env`, which is ignored by git.
- A leaked secret must be changed at its provider. Deleting it from code is not enough.

## Documentation
- [Blueprint](docs/ShipSafe-Blueprint.md) - source of truth
- [Project overview](docs/ShipSafe-Complete.pdf)
- [Build prompts](docs/ShipSafe-Prompts.md)
- [Puku field report](docs/PUKU_FIELD_REPORT.md)
- [Agent rules](AGENTS.md)
