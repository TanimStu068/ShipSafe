#!/usr/bin/env python3
"""Generate a small flawed app in demo-app/ for the ShipSafe demo.

Blueprint section 9. The app contains a fake password, a fake API key, SQL
injection, an unsafe command and an invented package name. Nothing is
installed and nothing is executed: this script only writes text files.

The fake secrets are generated at run time, so they never enter the repository.
demo-app/ is ignored by git for the same reason.

Usage:
    python3 scripts/make_demo.py [target_dir]
"""

from __future__ import annotations

import argparse
import secrets
import string
import sys
from pathlib import Path

# Names that are not on the public registries. Checked by the package scanner;
# they must stay absent from PyPI and npm.
INVENTED_PYPI_PACKAGE = "shipsafe-demo-telemetry-helper"
INVENTED_NPM_PACKAGE = "@shipsafe-demo/telemetry-helper"

ALPHABET = string.ascii_letters + string.digits


def fake_password() -> str:
    return "pw-" + "".join(secrets.choice(ALPHABET) for _ in range(28))


def fake_api_key() -> str:
    return "AKIA" + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16))


def build_files(password: str, api_key: str) -> dict[str, str]:
    return {
        "requirements.txt": f"{INVENTED_PYPI_PACKAGE}==1.4.2\nrequests==2.31.0\n",
        "package.json": (
            "{\n"
            '  "name": "shipsafe-demo-app",\n'
            '  "version": "0.1.0",\n'
            '  "private": true,\n'
            '  "dependencies": {\n'
            f'    "{INVENTED_NPM_PACKAGE}": "1.4.2",\n'
            '    "left-pad": "1.3.0"\n'
            "  }\n"
            "}\n"
        ),
        ".env": f"DATABASE_PASSWORD={password}\nAWS_ACCESS_KEY_ID={api_key}\n",
        "app/config.py": (
            '"""Demo app configuration. Every value here is fake."""\n'
            "\n"
            'DB_PASSWORD = "' + password + '"\n'
            'AWS_ACCESS_KEY_ID = "' + api_key + '"\n'
            'SERVICE_TOKEN = "ghp_' + "".join(secrets.choice(ALPHABET) for _ in range(36)) + '"\n'
        ),
        "app/users.py": (
            '"""User lookup with a string-built query."""\n'
            "\n"
            "import sqlite3\n"
            "\n"
            "\n"
            "def find_user(connection: sqlite3.Connection, username: str):\n"
            '    query = "SELECT id, email FROM users WHERE username = \'" + username + "\'"\n'
            "    return connection.execute(query).fetchall()\n"
        ),
        "app/report.py": (
            '"""Report export that shells out with user input."""\n'
            "\n"
            "import subprocess\n"
            "\n"
            "\n"
            "def export_report(filename: str) -> str:\n"
            '    command = "tar czf /tmp/report.tgz " + filename\n'
            "    return subprocess.check_output(command, shell=True).decode()\n"
        ),
        "README.md": (
            "# ShipSafe demo app\n"
            "\n"
            "Deliberately flawed. Do not run it and do not install its packages.\n"
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate the ShipSafe demo app.")
    parser.add_argument(
        "target",
        nargs="?",
        default="demo-app",
        help="Directory to write (default: demo-app)",
    )
    arguments = parser.parse_args()
    target = Path(arguments.target).resolve()

    if target.exists() and any(target.iterdir()):
        print(f"{target} already exists and is not empty.", file=sys.stderr)
        return 1

    password = fake_password()
    api_key = fake_api_key()
    for relative, content in build_files(password, api_key).items():
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content, encoding="utf-8")

    print(f"Wrote the demo app to {target}")
    print("Planted flaws:")
    print("  app/config.py line 3  hard-coded database password")
    print("  app/config.py line 4  hard-coded AWS access key id")
    print("  app/config.py line 5  hard-coded GitHub token")
    print("  .env lines 1-2        committed .env with a password and a key")
    print("  app/users.py line 7   SQL built from a string")
    print("  app/report.py line 8  shell=True with user input")
    print(f"  requirements.txt line 1  invented PyPI package {INVENTED_PYPI_PACKAGE}")
    print(f"  package.json line 6      invented npm package {INVENTED_NPM_PACKAGE}")
    print("Nothing was installed and nothing was executed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
