"""Generate ShipSafe's own demo app, read it as data, and delete it.

The "Try a vulnerable app" button needs a project to scan without asking the
reader to find one. ShipSafe generates its own deliberately flawed app with
``scripts/make_demo.py``, reads the generated files exactly the way it reads an
uploaded ZIP, and deletes the folder before the scan starts.

Two rules hold for every path in this module:

- The generated app is never executed and its packages are never installed.
  The only command run is ShipSafe's own generator script, which writes text
  files, and it is run as an argument list with no shell.
- The generated app never outlives the request. The temporary folder is removed
  in a ``finally`` block, so a failure anywhere still leaves nothing behind.

The scan that follows is an ordinary scan of an ordinary source tree, so its
findings are labelled as planted by the source name and by a fixed note.
"""

from __future__ import annotations

import logging
import subprocess
import sys
import tempfile
from pathlib import Path

from .config import REPO_DIR
from .fetch import IntakeError, SourceTree, load_from_folder, remove_tree

logger = logging.getLogger("shipsafe.demo")

MAKE_DEMO_SCRIPT = REPO_DIR / "scripts" / "make_demo.py"

# The stored source of a demo scan. The Report screen reads this prefix to say
# that the findings are planted flaws rather than problems in the reader's code.
DEMO_SOURCE = "demo:planted-flaws"

PLANTED_NOTE = (
    "This scan is of ShipSafe's own demo app, generated for this run and kept "
    "in memory only. Every finding here is a flaw planted on purpose, not a "
    "problem in your code."
)

GENERATOR_TIMEOUT_SECONDS = 30

# A fixed, minimal environment: no shell, no user site packages, no bytecode
# written next to the generated files.
GENERATOR_ENVIRONMENT = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONNOUSERSITE": "1",
}


class DemoUnavailable(Exception):
    """The demo app could not be generated or read.

    The message is ShipSafe's own wording; nothing from the generator's output
    or from the generated files is carried in it.
    """


def generate_demo_tree() -> SourceTree:
    """Write the demo app to a temporary folder, read it, and delete the folder.

    Returns an ordinary source tree whose ``source`` is :data:`DEMO_SOURCE` and
    whose notes say the findings are planted. The folder is gone before this
    function returns, whether it succeeded or not.
    """
    if not MAKE_DEMO_SCRIPT.is_file():
        raise DemoUnavailable("ShipSafe's demo generator is missing.")

    workdir = Path(tempfile.mkdtemp(prefix="shipsafe-demo-"))
    try:
        target = workdir / "demo-app"
        _run_generator(target)
        tree = load_from_folder(target)
    except IntakeError as error:
        # The reason code is ShipSafe's own; the message is not shown to a client.
        logger.error("the generated demo app could not be read: %s", error.reason)
        raise DemoUnavailable("The demo app could not be read.") from error
    finally:
        remove_tree(workdir)

    tree.source = DEMO_SOURCE
    if PLANTED_NOTE not in tree.notes:
        tree.notes.insert(0, PLANTED_NOTE)
    return tree


def _run_generator(target: Path) -> None:
    """Run ShipSafe's generator for ``target``.

    Only ShipSafe's own script runs. It is passed as an argument list with no
    shell, with a fixed environment, and with a timeout, so nothing from the
    generated app can influence the command.
    """
    command = [sys.executable, str(MAKE_DEMO_SCRIPT), str(target)]
    try:
        completed = subprocess.run(
            command,
            env=GENERATOR_ENVIRONMENT,
            cwd=str(target.parent),
            capture_output=True,
            timeout=GENERATOR_TIMEOUT_SECONDS,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as error:
        logger.error("the demo generator could not run")
        raise DemoUnavailable("The demo app could not be generated.") from error
    if completed.returncode != 0:
        # The generator's own output can name paths, so it is never surfaced.
        logger.error("the demo generator failed with code %d", completed.returncode)
        raise DemoUnavailable("The demo app could not be generated.")


def is_demo_source(source: object) -> bool:
    """True when a stored scan source is one of ShipSafe's own demo scans."""
    return isinstance(source, str) and source.startswith("demo:")
