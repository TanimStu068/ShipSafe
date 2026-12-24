"""Tests for ``shipsafe add npm|pip <package>``.

No test installs anything: the installer is replaced by a recorder that records
the argument array it was given. Registry answers come from a routing table, so
nothing touches the network.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from app.add import (
    EXIT_BLOCKED,
    EXIT_INSTALLED,
    EXIT_NOT_INSTALLED,
    AddError,
    Request,
    add,
    check_package,
    install_command,
    parse_specifier,
    project_environment,
)
from app.cli import EXIT_USAGE, main as cli_main
from app.manifests import NPM, PYPI
from app.registries import (
    NpmRegistry,
    OsvClient,
    PyPiRegistry,
    RegistryUnavailable,
    TimedCache,
)
from registries_support import RecordingTransport

OLD = "2015-01-01T00:00:00Z"
NEW = "2999-01-01T00:00:00Z"


class Installer:
    """Records the install instead of running it."""

    def __init__(self, returncode: int = 0, stderr: bytes = b"") -> None:
        self.calls: list[tuple[Request, str]] = []
        self.returncode = returncode
        self.stderr = stderr

    def __call__(self, request: Request, version: str) -> subprocess.CompletedProcess[bytes]:
        self.calls.append((request, version))
        return subprocess.CompletedProcess(
            args=install_command(request, version),
            returncode=self.returncode,
            stdout=b"",
            stderr=self.stderr,
        )


def npm_document(
    name: str = "left-pad",
    version: str = "1.3.0",
    dependencies: dict[str, str] | None = None,
    created: str = OLD,
) -> dict[str, Any]:
    return {
        "name": name,
        "dist-tags": {"latest": version},
        "time": {"created": created, version: created},
        "versions": {
            version: {
                "name": name,
                "version": version,
                "dependencies": dependencies or {},
                "hasInstallScript": False,
            }
        },
    }


def pypi_document(
    name: str = "requests",
    version: str = "2.31.0",
    requires: list[str] | None = None,
    created: str = OLD,
) -> dict[str, Any]:
    return {
        "info": {
            "name": name,
            "version": version,
            "requires_dist": requires if requires is not None else [],
        },
        "releases": {version: [{"upload_time_iso_8601": created}]},
    }


class Routes:
    """A routing table for RecordingTransport, with helpers for the fixtures."""

    def __init__(self) -> None:
        self.table: dict[str, Any] = {}
        # One entry per querybatch call, in call order. Each entry is the list
        # of advisory identifiers for the single query in that call.
        self.osv_results: list[list[str]] = [[]]
        self.osv_calls = 0
        self.advisories: dict[str, dict[str, Any]] = {}
        self.osv_error: Exception | None = None
        self.transport = RecordingTransport(self.table)
        self._wire()

    def _wire(self) -> None:
        def osv_batch(url: str, headers: dict[str, str] | None) -> tuple[int, Any]:
            if self.osv_error is not None:
                raise self.osv_error
            index = min(self.osv_calls, len(self.osv_results) - 1)
            self.osv_calls += 1
            ids = self.osv_results[index]
            return 200, {"results": [{"vulns": [{"id": item} for item in ids]}]}

        def osv_vuln(url: str, headers: dict[str, str] | None) -> tuple[int, Any]:
            identifier = url.rsplit("/", 1)[-1]
            if identifier not in self.advisories:
                raise AssertionError(f"no advisory recorded for {identifier}")
            return 200, self.advisories[identifier]

        self.table["api.osv.dev/v1/querybatch"] = osv_batch
        self.table["api.osv.dev/v1/vulns"] = osv_vuln

    def npm(self, name: str, document: dict[str, Any] | None, not_found: bool = False) -> None:
        if not_found:
            self.table[f"registry.npmjs.org/{name}"] = (404, None)
            return

        def answer(url: str, headers: dict[str, str] | None) -> tuple[int, Any]:
            accept = (headers or {}).get("Accept", "")
            return 200, document

        self.table[f"registry.npmjs.org/{name}"] = answer

    def pypi(self, name: str, document: dict[str, Any] | None, not_found: bool = False) -> None:
        key = f"pypi.org/pypi/{name}"
        if not_found:
            self.table[key] = (404, None)
            return
        self.table[key] = (200, document)

    def clients(self):
        return (
            NpmRegistry(transport=self.transport, cache=TimedCache()),
            PyPiRegistry(transport=self.transport, cache=TimedCache()),
            OsvClient(transport=self.transport, cache=TimedCache()),
        )


def request_for(
    ecosystem: str = NPM,
    name: str = "left-pad",
    version: str | None = None,
    tmp_path: Path | None = None,
    **overrides: Any,
) -> Request:
    return Request(
        ecosystem=ecosystem,
        name=name,
        version=version,
        project=tmp_path or Path("/tmp"),
        allow_scripts=overrides.get("allow_scripts", False),
        assume_yes=overrides.get("assume_yes", True),
        dry_run=overrides.get("dry_run", False),
    )


def text(result) -> str:
    return "\n".join(result.lines)


def make_project_venv(project: Path, name: str = ".venv") -> Path:
    """A fake project virtual environment: just the interpreter pip_prefix looks for."""
    interpreter = project / name / "bin" / "python"
    interpreter.parent.mkdir(parents=True, exist_ok=True)
    interpreter.write_text("#!/bin/sh\n")
    return interpreter


# --- the specifier ---------------------------------------------------------


def test_a_plain_npm_name_has_no_version() -> None:
    assert parse_specifier(NPM, "left-pad") == ("left-pad", None)


def test_an_npm_name_with_an_exact_version_is_split() -> None:
    assert parse_specifier(NPM, "left-pad@1.3.0") == ("left-pad", "1.3.0")


def test_a_scoped_npm_name_is_split_after_the_scope() -> None:
    assert parse_specifier(NPM, "@scope/pkg@1.2.3") == ("@scope/pkg", "1.2.3")
    assert parse_specifier(NPM, "@scope/pkg") == ("@scope/pkg", None)


def test_an_npm_range_is_refused() -> None:
    with pytest.raises(AddError) as raised:
        parse_specifier(NPM, "left-pad@^1.3.0")
    assert "exact npm version" in str(raised.value)


def test_a_pip_name_with_an_exact_version_is_split() -> None:
    assert parse_specifier(PYPI, "requests==2.31.0") == ("requests", "2.31.0")


def test_a_pip_name_is_normalised() -> None:
    assert parse_specifier(PYPI, "Flask_SQLAlchemy") == ("flask-sqlalchemy", None)


def test_a_pip_range_is_refused() -> None:
    with pytest.raises(AddError):
        parse_specifier(PYPI, "requests>=2.31.0")


def test_a_name_that_is_not_a_registry_name_is_refused() -> None:
    for bad in ("left pad", "left;rm -rf /", "$(id)", "a/b/c", ""):
        with pytest.raises(AddError):
            parse_specifier(NPM, bad)


# --- the checks ------------------------------------------------------------


def test_a_missing_package_is_a_blocker() -> None:
    routes = Routes()
    routes.npm("nope-not-real", None, not_found=True)
    checked = check_package(NPM, "nope-not-real", None, *routes.clients())
    assert checked.found is False
    assert "not found on the public npm registry" in checked.blockers[0]


def test_a_very_new_package_is_a_warning() -> None:
    routes = Routes()
    routes.npm("brandnew", npm_document("brandnew", created=NEW))
    checked = check_package(NPM, "brandnew", None, *routes.clients())
    assert checked.warnings
    assert "within the last" in checked.warnings[0]


def test_a_name_close_to_a_popular_package_is_a_warning() -> None:
    routes = Routes()
    routes.npm("lodahs", npm_document("lodahs"))
    checked = check_package(NPM, "lodahs", None, *routes.clients())
    assert any("close to the popular package lodash" in item for item in checked.warnings)


def test_an_install_script_is_a_warning() -> None:
    document = npm_document("withscript")
    document["versions"]["1.3.0"]["hasInstallScript"] = True
    routes = Routes()
    routes.npm("withscript", document)
    checked = check_package(NPM, "withscript", None, *routes.clients())
    assert any("install script" in item for item in checked.warnings)


def test_an_advisory_is_a_blocker() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document())
    routes.osv_results = [["GHSA-xxxx-yyyy-zzzz"]]
    routes.advisories["GHSA-xxxx-yyyy-zzzz"] = {
        "id": "GHSA-xxxx-yyyy-zzzz",
        "summary": "A problem in this version.",
        "database_specific": {"severity": "HIGH"},
    }
    checked = check_package(NPM, "left-pad", None, *routes.clients())
    assert checked.blockers
    assert "GHSA-xxxx-yyyy-zzzz" in checked.blockers[0]
    assert "high" in checked.blockers[0]


def test_a_blocker_names_the_version_that_fixes_it() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document())
    routes.osv_results = [["GHSA-xxxx-yyyy-zzzz"]]
    routes.advisories["GHSA-xxxx-yyyy-zzzz"] = {
        "id": "GHSA-xxxx-yyyy-zzzz",
        "summary": "A problem in this version.",
        "database_specific": {"severity": "HIGH"},
        "affected": [{"ranges": [{"type": "SEMVER", "events": [{"fixed": "1.3.1"}]}]}],
    }
    checked = check_package(NPM, "left-pad", None, *routes.clients())
    assert "Fixed in 1.3.1" in checked.blockers[0]


def test_a_blocker_says_when_no_fix_is_published() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document())
    routes.osv_results = [["GHSA-xxxx-yyyy-zzzz"]]
    routes.advisories["GHSA-xxxx-yyyy-zzzz"] = {
        "id": "GHSA-xxxx-yyyy-zzzz",
        "summary": "A problem in this version.",
        "database_specific": {"severity": "HIGH"},
    }
    checked = check_package(NPM, "left-pad", None, *routes.clients())
    assert "No fixed version is published" in checked.blockers[0]


def test_a_pinned_version_that_does_not_exist_is_a_blocker() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document())
    checked = check_package(NPM, "left-pad", "9.9.9", *routes.clients())
    assert checked.blockers
    assert "not published" in checked.blockers[0]


def test_an_unreachable_registry_installs_nothing() -> None:
    routes = Routes()
    routes.table["registry.npmjs.org/left-pad"] = RegistryUnavailable("down")
    with pytest.raises(AddError) as raised:
        check_package(NPM, "left-pad", None, *routes.clients())
    assert "could not be reached" in str(raised.value)


def test_an_unreachable_osv_installs_nothing() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document())
    routes.osv_error = RegistryUnavailable("down")
    with pytest.raises(AddError) as raised:
        check_package(NPM, "left-pad", None, *routes.clients())
    assert "OSV" in str(raised.value)


# --- dependencies ----------------------------------------------------------


def test_npm_dependencies_are_checked() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document(dependencies={"dep-one": "1.0.0"}))
    routes.npm("dep-one", npm_document("dep-one", "1.0.0"))
    installer = Installer()
    result = add(request_for(), *routes.clients(), installer=installer)
    assert result.exit_code == EXIT_INSTALLED
    assert "Dependencies checked (1)" in text(result)
    assert "dep-one 1.0.0" in text(result)


def test_a_missing_dependency_blocks_the_install() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document(dependencies={"ghost-dep": "1.0.0"}))
    routes.npm("ghost-dep", None, not_found=True)
    installer = Installer()
    result = add(request_for(), *routes.clients(), installer=installer)
    assert result.exit_code == EXIT_BLOCKED
    assert "ghost-dep" in text(result)
    assert installer.calls == []


def test_a_vulnerable_dependency_blocks_the_install() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document(dependencies={"dep-one": "1.0.0"}))
    routes.npm("dep-one", npm_document("dep-one", "1.0.0"))
    routes.osv_results = [[], ["GHSA-aaaa-bbbb-cccc"]]
    routes.advisories["GHSA-aaaa-bbbb-cccc"] = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "summary": "Broken.",
        "database_specific": {"severity": "CRITICAL"},
    }
    installer = Installer()
    result = add(request_for(), *routes.clients(), installer=installer)
    assert result.exit_code == EXIT_BLOCKED
    assert "GHSA-aaaa-bbbb-cccc" in text(result)
    assert installer.calls == []


def test_a_package_with_no_dependencies_says_so() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document(dependencies={}))
    result = add(request_for(), *routes.clients(), installer=Installer())
    assert "this version declares none" in text(result)


def test_pypi_dependencies_are_checked_and_extras_are_skipped(tmp_path: Path) -> None:
    make_project_venv(tmp_path)
    routes = Routes()
    routes.pypi(
        "requests",
        pypi_document(requires=["urllib3>=1.21.1", "pytest; extra == 'test'"]),
    )
    routes.pypi("urllib3", pypi_document("urllib3", "2.0.0"))
    result = add(
        request_for(PYPI, "requests", None, tmp_path=tmp_path),
        *routes.clients(),
        installer=Installer(),
    )
    assert result.exit_code == EXIT_INSTALLED
    assert "urllib3" in text(result)
    assert "    pytest " not in text(result)


def test_the_output_says_only_direct_dependencies_were_checked() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document(dependencies={"dep-one": "1.0.0"}))
    routes.npm("dep-one", npm_document("dep-one", "1.0.0"))
    result = add(request_for(), *routes.clients(), installer=Installer())
    assert "Only the direct dependencies were checked" in text(result)
    assert "Their own dependencies were not checked" in text(result)


def test_a_dependency_range_is_reported_as_checked_at_latest() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document(dependencies={"dep-one": "^1.0.0"}))
    routes.npm("dep-one", npm_document("dep-one", "1.4.0"))
    result = add(request_for(), *routes.clients(), installer=Installer())
    assert "checked at the version the registry currently calls latest" in text(result)


def test_a_blocked_package_does_not_claim_its_dependencies_were_checked() -> None:
    routes = Routes()
    routes.npm("ghost", None, not_found=True)
    result = add(request_for(name="ghost"), *routes.clients(), installer=Installer())
    assert "Dependencies: not checked" in text(result)
    assert "declares none" not in text(result)


def test_optional_dependencies_are_checked() -> None:
    document = npm_document(dependencies={"dep-one": "1.0.0"})
    document["versions"]["1.3.0"]["optionalDependencies"] = {"dep-two": "2.0.0"}
    routes = Routes()
    routes.npm("left-pad", document)
    routes.npm("dep-one", npm_document("dep-one", "1.0.0"))
    routes.npm("dep-two", npm_document("dep-two", "2.0.0"))
    result = add(request_for(), *routes.clients(), installer=Installer())
    assert result.exit_code == EXIT_INSTALLED
    assert "dep-one" in text(result)
    assert "dep-two" in text(result)


def test_peer_dependencies_are_reported_as_not_checked_and_asked_about() -> None:
    document = npm_document(dependencies={})
    document["versions"]["1.3.0"]["peerDependencies"] = {"react": ">=17"}
    routes = Routes()
    routes.npm("left-pad", document)
    installer = Installer()
    result = add(
        request_for(assume_yes=False), *routes.clients(), installer=installer
    )
    assert "peer dependencies were not checked" in text(result)
    assert result.exit_code == EXIT_NOT_INSTALLED  # asked, and nobody answered
    assert installer.calls == []


# --- the install command ---------------------------------------------------


def test_the_install_command_is_an_argument_array_with_the_exact_version() -> None:
    command = install_command(request_for(NPM, "left-pad"), "1.3.0")
    assert command[:2] == ["npm", "install"]
    assert "left-pad@1.3.0" in command
    assert "--save-exact" in command


def test_npm_install_scripts_are_disabled_by_default() -> None:
    command = install_command(request_for(NPM, "left-pad"), "1.3.0")
    assert "--ignore-scripts" in command
    assert "--ignore-scripts" not in install_command(
        request_for(NPM, "left-pad", allow_scripts=True), "1.3.0"
    )


def test_the_environment_also_disables_npm_scripts() -> None:
    assert project_environment(request_for())["NPM_CONFIG_IGNORE_SCRIPTS"] == "true"
    assert "NPM_CONFIG_IGNORE_SCRIPTS" not in project_environment(
        request_for(allow_scripts=True)
    )


def test_pip_installs_the_exact_version(tmp_path: Path) -> None:
    make_project_venv(tmp_path)
    command = install_command(request_for(PYPI, "requests", tmp_path=tmp_path), "2.31.0")
    assert "install" in command
    assert command[-1] == "requests==2.31.0"


def test_pip_without_a_virtual_environment_installs_nothing(tmp_path: Path) -> None:
    """Without an environment ShipSafe cannot tell where pip would install."""
    routes = Routes()
    routes.pypi("six", pypi_document("six", "1.16.0"))
    installer = Installer()
    result = add(
        request_for(PYPI, "six", None, tmp_path=tmp_path),
        *routes.clients(),
        installer=installer,
    )
    assert result.exit_code == EXIT_NOT_INSTALLED
    assert "virtual environment" in text(result)
    assert installer.calls == []


def test_pip_prefers_a_virtual_environment_in_the_project(tmp_path: Path) -> None:
    interpreter = make_project_venv(tmp_path)
    command = install_command(request_for(PYPI, "requests", tmp_path=tmp_path), "2.31.0")
    assert command[0] == str(interpreter)
    assert command[1:3] == ["-m", "pip"]


def test_pip_prefers_an_activated_virtual_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    activated = tmp_path / "elsewhere" / "bin" / "python"
    activated.parent.mkdir(parents=True)
    activated.write_text("#!/bin/sh\n")
    monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path / "elsewhere"))
    command = install_command(request_for(PYPI, "requests", tmp_path=tmp_path), "2.31.0")
    assert command[0] == str(activated)


def test_pip_never_installs_into_shipsafe_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Installing into the interpreter ShipSafe runs from would change ShipSafe."""
    monkeypatch.setenv("VIRTUAL_ENV", str(Path(sys.executable).parent.parent))
    routes = Routes()
    routes.pypi("six", pypi_document("six", "1.16.0"))
    installer = Installer()
    result = add(
        request_for(PYPI, "six", None, tmp_path=tmp_path),
        *routes.clients(),
        installer=installer,
    )
    assert result.exit_code == EXIT_NOT_INSTALLED
    assert "would change ShipSafe itself" in text(result)
    assert installer.calls == []


def test_the_checked_version_is_the_installed_version() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document(version="1.3.0"))
    installer = Installer()
    result = add(request_for(), *routes.clients(), installer=installer)
    assert result.installed
    assert installer.calls[0][1] == "1.3.0"
    assert "left-pad@1.3.0" in install_command(*installer.calls[0])


def test_a_pinned_version_is_installed_as_pinned() -> None:
    routes = Routes()
    document = npm_document(version="1.3.0")
    document["dist-tags"]["latest"] = "1.3.0"
    document["versions"]["1.2.0"] = {
        "name": "left-pad",
        "version": "1.2.0",
        "dependencies": {},
    }
    document["time"]["1.2.0"] = OLD
    routes.npm("left-pad", document)
    installer = Installer()
    result = add(request_for(version="1.2.0"), *routes.clients(), installer=installer)
    assert result.exit_code == EXIT_INSTALLED
    assert installer.calls[0][1] == "1.2.0"


# --- blocking, warnings and confirmation -----------------------------------


def test_a_missing_package_blocks_and_installs_nothing() -> None:
    routes = Routes()
    routes.npm("ghost", None, not_found=True)
    installer = Installer()
    result = add(request_for(name="ghost"), *routes.clients(), installer=installer)
    assert result.exit_code == EXIT_BLOCKED
    assert "not found on the public npm registry" in text(result)
    assert installer.calls == []


def test_a_vulnerable_package_blocks_and_installs_nothing() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document())
    routes.osv_results = [["GHSA-1111-2222-3333"]]
    routes.advisories["GHSA-1111-2222-3333"] = {
        "id": "GHSA-1111-2222-3333",
        "summary": "Bad.",
        "database_specific": {"severity": "HIGH"},
    }
    installer = Installer()
    result = add(request_for(), *routes.clients(), installer=installer)
    assert result.exit_code == EXIT_BLOCKED
    assert installer.calls == []


def test_a_warning_asks_and_a_declined_answer_installs_nothing() -> None:
    routes = Routes()
    routes.npm("brandnew", npm_document("brandnew", created=NEW))
    installer = Installer()
    result = add(
        request_for(name="brandnew", assume_yes=False),
        *routes.clients(),
        installer=installer,
    )
    assert result.exit_code == EXIT_NOT_INSTALLED
    assert "ShipSafe found warnings" in text(result)
    assert installer.calls == []


def test_a_warning_asked_and_accepted_installs() -> None:
    routes = Routes()
    routes.npm("brandnew", npm_document("brandnew", created=NEW))
    installer = Installer()
    result = add(
        request_for(name="brandnew", assume_yes=True),
        *routes.clients(),
        installer=installer,
    )
    assert result.exit_code == EXIT_INSTALLED
    assert len(installer.calls) == 1


def test_yes_does_not_bypass_a_blocker() -> None:
    routes = Routes()
    routes.npm("ghost", None, not_found=True)
    installer = Installer()
    result = add(
        request_for(name="ghost", assume_yes=True), *routes.clients(), installer=installer
    )
    assert result.exit_code == EXIT_BLOCKED
    assert installer.calls == []


def test_a_dry_run_installs_nothing_and_shows_the_command() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document())
    installer = Installer()
    result = add(
        request_for(dry_run=True), *routes.clients(), installer=installer
    )
    assert result.exit_code == EXIT_NOT_INSTALLED
    assert "npm install" in text(result)
    assert installer.calls == []


def test_a_failed_install_is_reported() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document())
    installer = Installer(returncode=1, stderr=b"npm ERR! failed\n")
    result = add(request_for(), *routes.clients(), installer=installer)
    assert result.exit_code == EXIT_NOT_INSTALLED
    assert "the install failed with exit code 1" in text(result)


def test_a_check_that_could_not_run_installs_nothing() -> None:
    routes = Routes()
    routes.npm("left-pad", npm_document())
    routes.table["registry.npmjs.org/dep"] = (404, None)
    routes.npm("left-pad", npm_document(dependencies={"dep": "1.0.0"}))
    routes.table["registry.npmjs.org/dep"] = RegistryUnavailable("down")
    installer = Installer()
    result = add(request_for(), *routes.clients(), installer=installer)
    assert result.exit_code == EXIT_NOT_INSTALLED
    assert "Nothing was installed" in text(result)
    assert installer.calls == []


# --- the command -----------------------------------------------------------


def test_the_command_refuses_a_range(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert cli_main(["add", "npm", "left-pad@^1.3.0"]) == EXIT_USAGE
    assert "exact npm version" in capsys.readouterr().err


def test_the_command_refuses_an_unknown_ecosystem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as raised:
        cli_main(["add", "cargo", "serde"])
    assert raised.value.code == EXIT_USAGE


def test_the_command_help_states_the_exit_codes(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as raised:
        cli_main(["add", "npm", "--help"])
    assert raised.value.code == 0
    text_out = capsys.readouterr().out
    assert "0  the package was installed" in text_out
    assert "1  blocked" in text_out
    assert "--allow-scripts" in text_out


# --- the boundary: only this command installs, and only on request ---------


def test_only_the_command_reaches_the_installer() -> None:
    """`scan` and `guard` read code as data; they must never reach the installer.

    ``cli.py`` is the command surface, and it imports the installer only inside
    the ``add`` handler, so running ``scan`` or ``guard`` never loads it.
    """
    import ast

    package = Path(__file__).resolve().parent.parent / "app"
    offenders: list[str] = []
    top_level_imports_in_cli: list[str] = []
    for path in sorted(package.glob("*.py")):
        if path.name == "add.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        if path.name == "cli.py":
            # Module-level imports only: a function-level import inside the
            # `add` handler does not load the installer for other commands.
            for node in tree.body:
                if isinstance(node, ast.ImportFrom) and node.module in {"add", "app.add"}:
                    top_level_imports_in_cli.append("cli.py")
                if isinstance(node, ast.Import) and any(
                    alias.name in {"add", "app.add"} for alias in node.names
                ):
                    top_level_imports_in_cli.append("cli.py")
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module in {"add", "app.add"}:
                offenders.append(path.name)
            if isinstance(node, ast.Import) and any(
                alias.name in {"add", "app.add"} for alias in node.names
            ):
                offenders.append(path.name)
    assert offenders == [], f"these modules can reach the installer: {offenders}"
    assert top_level_imports_in_cli == [], "cli.py imports the installer at module level"


def test_the_command_takes_no_folder_argument(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It installs into the folder you are standing in; it cannot be pointed elsewhere."""
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as raised:
        cli_main(["add", "npm", "left-pad", "--folder", "/somewhere/else"])
    assert raised.value.code == EXIT_USAGE


def test_the_install_never_goes_through_a_shell(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorded: dict[str, Any] = {}

    def fake_run(command, **kwargs):
        recorded["command"] = command
        recorded["kwargs"] = kwargs
        return subprocess.CompletedProcess(args=command, returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr("app.add.subprocess.run", fake_run)
    from app.add import run_install

    run_install(request_for(NPM, "left-pad", tmp_path=tmp_path), "1.3.0")
    assert isinstance(recorded["command"], list)
    assert "shell" not in recorded["kwargs"] or recorded["kwargs"]["shell"] is False
    assert recorded["kwargs"]["cwd"] == str(tmp_path)


def test_a_name_that_looks_like_a_command_is_refused_before_any_check() -> None:
    """The name is validated before it can reach a registry or a command line."""
    for hostile in ("left-pad; rm -rf /", "left-pad && id", "`id`", "left-pad|sh"):
        with pytest.raises(AddError):
            parse_specifier(NPM, hostile)
