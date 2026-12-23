# ShipSafe

**AI writes the code. ShipSafe checks it before you ship it.**

> **Status: in development.** The features below are the plan and will be ticked off as they are built.

## The problem
AI coding tools help us build fast, but the code can contain exposed passwords, unsafe patterns, or package names that do not exist. Attackers can register invented names and use them to spread malware.

## How it works
1. **Find:** paste a GitHub URL or upload a ZIP.
2. **Explain:** get a clear verdict and each problem in plain language, with a suggested fix.
3. **Prove:** scan again to see what was fixed, what remains and what is new.

## Planned features
- [ ] Secret detection, with values masked
- [ ] Missing or suspicious npm and PyPI package checks
- [ ] Known vulnerability lookup through OSV
- [ ] Risky code checks for Python and JavaScript/TypeScript
- [ ] Verdict and report dashboard
- [ ] AI explanations in English and Bangla (optional)
- [ ] "Fix with Puku" prompt
- [ ] Before and after comparison
- [ ] Command-line tool and GitHub Action

## Verdicts
| Verdict | Meaning |
|---|---|
| Do not ship | A critical or high finding exists |
| Review before shipping | Only medium or low findings |
| No known issues found | All checks finished with no findings |
| Scan incomplete | A check failed or files were skipped, with no high finding |

## Tech stack
React, TypeScript, Vite, Tailwind, Python, FastAPI, Semgrep, SQLite.

## Getting started
Setup commands will be added once the project skeleton is built and tested.

## Safety
- ShipSafe reads code. It never runs it or installs its packages.
- Keys and passwords belong in `.env`, which must not be committed.
- A leaked secret must be changed at its provider. Deleting it from the code is not enough.

## Limitations
ShipSafe only checks what is listed above. A clean result does not prove that an application is secure.

## Documentation
- [Project blueprint](docs/ShipSafe-Blueprint.md)
- [Project_overview](docs/ShipSafe-Complete.pdf)
- [Project_prompts](docs/ShipSafe-Prompts.md)
