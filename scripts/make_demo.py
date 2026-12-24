#!/usr/bin/env python3
"""Generate a small flawed app in demo-app/ for the ShipSafe demo.

Blueprint section 9. The app contains a fake password, a fake API key, SQL
injection, an unsafe command and an invented package name. Nothing is
installed and nothing is executed: this script only writes text files.

The fake secrets are generated at run time, so they never enter the repository.
demo-app/ is ignored by git for the same reason.

Usage:
    python3 scripts/make_demo.py [target_dir]
    python3 scripts/make_demo.py demo-app --with-repo

``--with-repo`` also makes the target a git repository with one commit, so the
demo can show a push being blocked by ``shipsafe guard``.
"""

from __future__ import annotations

import argparse
import secrets
import string
import subprocess
import sys
from pathlib import Path

# Names that are not on the public registries. Checked by the package scanner;
# they must stay absent from PyPI and npm.
INVENTED_PYPI_PACKAGE = "shipsafe-demo-telemetry-helper"
INVENTED_NPM_PACKAGE = "@shipsafe-demo/telemetry-helper"

ALPHABET = string.ascii_letters + string.digits

GIT_ENVIRONMENT = {
    "PATH": "/usr/bin:/bin",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_AUTHOR_NAME": "ShipSafe demo",
    "GIT_AUTHOR_EMAIL": "demo@example.invalid",
    "GIT_COMMITTER_NAME": "ShipSafe demo",
    "GIT_COMMITTER_EMAIL": "demo@example.invalid",
}


def make_repository(target: Path) -> None:
    """Turn the generated app into a git repository with one commit.

    Only git's own commands run here, and only in the folder this script just
    wrote. Nothing from the demo app is executed.
    """
    for arguments in (
        ("init", "--initial-branch=main"),
        ("add", "-A"),
        ("commit", "-m", "Add the demo app"),
    ):
        completed = subprocess.run(
            ["git", *arguments],
            cwd=str(target),
            env=GIT_ENVIRONMENT,
            capture_output=True,
            check=False,
        )
        if completed.returncode != 0:
            # git's own message can quote a file name from the app, so it is
            # not printed.
            raise SystemExit(
                f"git {' '.join(arguments)} failed, so the demo repository was not created."
            )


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
            '    return connection.execute("SELECT id, email FROM users WHERE username = \'" + username + "\'").fetchall()\n'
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
    parser.add_argument(
        "--with-repo",
        action="store_true",
        help=(
            "also make the target a git repository with one commit, so the demo "
            "can show a blocked push"
        ),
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

    if arguments.with_repo:
        make_repository(target)
        print()
        print("The folder is a git repository with one commit.")
        print("To show a blocked push:")
        print("  shipsafe guard install")
        print("  git commit --allow-empty -m 'a change'")
        print("  git push origin main        # blocked by the guard")
        print("To show a blocked package:")
        print(f"  shipsafe add npm {INVENTED_NPM_PACKAGE}")
        print(f"  shipsafe add pip {INVENTED_PYPI_PACKAGE}")

    print("Nothing was installed and nothing was executed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
