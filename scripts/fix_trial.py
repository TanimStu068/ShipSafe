"""Real end-to-end trial of Generate fix, run outside the repository.

Usage:
    .venv/bin/python scripts/fix_trial.py
"""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(BACKEND))

from app.config import AiSettings
from app.fetch import load_from_folder
from app.fixes import FixStore, generate_fix
from app.models import ScannerName
from app.scan import run_scanners

PROJECT = Path("/tmp/fixtrial/project")
(PROJECT / "app").mkdir(parents=True, exist_ok=True)
(PROJECT / "app" / "report.py").write_text(
    "import subprocess\n"
    "\n"
    "\n"
    "def export(filename):\n"
    '    return subprocess.check_output("tar " + filename, shell=True)\n'
)
(PROJECT / "package.json").write_text(
    '{\n  "dependencies": {\n    "lodash": "4.17.20"\n  }\n}\n'
)

REPLACEMENT = '    return subprocess.check_output(["tar", filename])'
requests_seen: list[dict] = []


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        requests_seen.append({"payload": body, "auth": self.headers.get("Authorization", "")})
        answer = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {"replacement_lines": [REPLACEMENT], "why": "The shell is removed."}
                        )
                    }
                }
            ]
        }
        raw = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):  # noqa: D102
        return


server = HTTPServer(("127.0.0.1", 8931), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()

tree = load_from_folder(PROJECT)
result = run_scanners(tree)
print("== findings in the real tree ==")
for item in result.findings:
    print(f"  {item.scanner.value:16} {item.rule:32} {item.file}:{item.line}")

store = FixStore()


def record_for(item) -> dict:
    return {
        "id": "x",
        "scan_id": "y",
        "scanner": item.scanner.value,
        "rule": item.rule,
        "severity": item.severity.value,
        "file": item.file,
        "line": item.line,
        "masked_snippet": item.masked_snippet,
        "fingerprint": item.fingerprint,
        "subject": item.subject,
    }


print("\n== rule path (real OSV + npm) ==")
advisory = [i for i in result.findings if i.scanner is ScannerName.VULNERABILITIES]
if not advisory:
    print("  no advisory finding was produced; nothing to upgrade")
for item in advisory:
    outcome = generate_fix(record_for(item), tree, AiSettings("", "", ""), store)
    print(f"  status={outcome.status} source={outcome.source}")
    print(f"  reason={outcome.reason or outcome.label}")
    print(f"  notes={outcome.notes}")
    if outcome.diff:
        print("  --- diff ---")
        print("\n".join("  " + line for line in outcome.diff.splitlines()))

print("\n== ai path (real HTTP transport, real Semgrep rescan) ==")
settings = AiSettings("http://127.0.0.1:8931/v1", "sk-trial-" + "z" * 20, "trial-model")
risky = [i for i in result.findings if i.scanner is ScannerName.RISKY_CODE]
for item in risky:
    outcome = generate_fix(record_for(item), tree, settings, store)
    print(f"  status={outcome.status} source={outcome.source}")
    print(f"  reason={outcome.reason or outcome.label}")
    print(f"  notes={outcome.notes}")
    if outcome.diff:
        print("  --- diff ---")
        print("\n".join("  " + line for line in outcome.diff.splitlines()))
        print("  patch stored:", bool(store.get(outcome.fix_id)))

print("\n== the model request ==")
if requests_seen:
    sent = json.dumps(requests_seen[0]["payload"])
    print("  auth header present:", bool(requests_seen[0]["auth"]))
    print("  contains the marked line:", ">>> 5:" in sent)
    print("  payload chars:", len(sent))

print("\n== ai path with no model configured ==")
for item in risky:
    outcome = generate_fix(record_for(item), tree, AiSettings("", "", ""), store)
    print(f"  status={outcome.status} reason={outcome.reason}")

print("\n== the original files after both fixes ==")
print((PROJECT / "app" / "report.py").read_text())
print((PROJECT / "package.json").read_text())

server.shutdown()
