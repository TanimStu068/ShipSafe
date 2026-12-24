"""``shipsafe add npm|pip <package>`` - check a package, then install it.

This is the only part of ShipSafe that installs anything. It exists because a
person typing a package name is the moment a name that an AI invented gets into
a project, and checking that name is the whole point of ShipSafe.

The rules, and why each one is here:

- **Only the user's own project, only on an explicit command.** Nothing else in
  ShipSafe installs a package. ``scan`` and ``guard`` read code as data and
  never run an installer; they do not import this module.
- **The exact version that was checked is the version that is installed.** The
  version is resolved from the registry, checked, and then pinned on the install
  command line. Nothing is re-resolved by the installer.
- **A missing package blocks.** A name that is not on the public registry may
  be private, or it may be a misspelling that somebody else registered, so the
  text says "not found on the public registry" and never "malware".
- **A known vulnerability blocks.** Any published advisory for the exact version
  blocks the install.
- **Warnings ask.** A very new package, a name close to a popular package, and
  an npm install script are warnings. Each one is printed with its reason and
  the install stops for a typed "yes" unless ``--yes`` was given.
- **Install scripts are off by default for npm.** ``--ignore-scripts`` is always
  passed, so nothing in the package runs on this machine unless the user passes
  ``--allow-scripts`` and answers the warning.
- **Commands are argument arrays.** No shell is involved, so a package name can
  never become another command. Names are validated first as well.
- **Dependencies are checked, or the output says they were not.** The
  dependencies of the resolved version are read from the registry and each one
  is checked the same way. A dependency that cannot be resolved is reported by
  name; a check that could not run at all is reported as not checked.

Exit codes:

| Code | Meaning                                                        |
|------|----------------------------------------------------------------|
| 0    | The package was installed                                      |
| 1    | Blocked: the package is missing or has a known vulnerability   |
| 2    | Nothing was installed: the user declined, or a check failed    |
| 3    | The command could not be run                                   |
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .manifests import NPM, PYPI, REQUIREMENT_LINE, normalise_pypi_name
from .registries import (
    NPM_REGISTRY,
    PYPI_REGISTRY,
    NpmRegistry,
    OsvClient,
    PyPiRegistry,
    RegistryUnavailable,
)
from .scanners.packages import VERY_NEW_DAYS, similar_popular_name

EXIT_INSTALLED = 0
EXIT_BLOCKED = 1
EXIT_NOT_INSTALLED = 2
EXIT_CANNOT_RUN = 3

NPM_NAME = re.compile(r"^(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$")
PYPI_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+!_-]*$")
EXACT_NPM_VERSION = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")

MAX_NAME_LENGTH = 214
MAX_DEPENDENCIES_CHECKED = 200
INSTALL_TIMEOUT_SECONDS = 600
ADVISORY_SEVERITIES = ("critical", "high", "medium", "low")


class AddError(Exception):
    """Something the command could not do, with a message that is safe to show."""


# --- what is being asked for ----------------------------------------------


@dataclass(frozen=True)
class Request:
    ecosystem: str
    name: str
    version: str | None
    project: Path
    allow_scripts: bool
    assume_yes: bool
    dry_run: bool


def parse_specifier(ecosystem: str, specifier: str) -> tuple[str, str | None]:
    """Split ``name`` or ``name@version`` / ``name==version`` into its parts.

    The version, when given, must be an exact version. A range is refused,
    because ShipSafe installs the exact version it checked and a range would
    let the installer pick a different one.
    """
    text = specifier.strip()
    if not text or len(text) > MAX_NAME_LENGTH + 60:
        raise AddError("That package name is not valid.")

    if ecosystem == NPM:
        if text.startswith("@"):
            at = text.find("@", 1 + text.find("/"))
        else:
            at = text.find("@")
        if at > 0:
            name, version = text[:at], text[at + 1 :]
        else:
            name, version = text, None
        if not NPM_NAME.match(name) or len(name) > MAX_NAME_LENGTH:
            raise AddError("That npm package name is not valid.")
        if version is not None:
            version = version.lstrip("v")
            if not EXACT_NPM_VERSION.match(version):
                raise AddError(
                    "Give an exact npm version, for example left-pad@1.3.0. "
                    "ShipSafe installs the exact version it checked, so a range "
                    "such as ^1.3.0 is refused."
                )
        return name, version

    if "==" in text:
        name, _, version = text.partition("==")
    elif "@" in text:
        raise AddError("For pip, write the version as name==version.")
    else:
        name, version = text, None
    if version is None and any(operator in text for operator in (">=", "<=", "~=", "!=", ">", "<")):
        raise AddError(
            "Give an exact version, for example requests==2.31.0. ShipSafe "
            "installs the exact version it checked, so a range such as "
            "requests>=2.31.0 is refused."
        )
    name = normalise_pypi_name(name.strip())
    if not PYPI_NAME.match(name) or len(name) > MAX_NAME_LENGTH:
        raise AddError("That pip package name is not valid.")
    if version is not None:
        version = version.strip()
        if not VERSION.match(version):
            raise AddError(
                "Give an exact version, for example requests==2.31.0. "
                "ShipSafe installs the exact version it checked."
            )
    return name, version


# --- one checked package --------------------------------------------------


@dataclass
class Checked:
    name: str
    ecosystem: str
    version: str | None
    found: bool
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    advisories: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    unchecked: list[str] = field(default_factory=list)


@dataclass
class Plan:
    ecosystem: str
    project: Path
    package: Checked
    dependencies: list[Checked] = field(default_factory=list)
    # A check that could not run at all. Nothing is installed when this is set.
    unchecked: list[str] = field(default_factory=list)
    # Something ShipSafe deliberately did not check, and says so. This is a
    # warning, not a stop: the reader is told and is asked to confirm.
    not_checked: list[str] = field(default_factory=list)
    ranged_dependencies: list[str] = field(default_factory=list)
    resolution_failed: bool = False

    @property
    def blockers(self) -> list[str]:
        items = [f"{self.package.name}: {reason}" for reason in self.package.blockers]
        for dependency in self.dependencies:
            items.extend(f"{dependency.name}: {reason}" for reason in dependency.blockers)
        return items

    @property
    def warnings(self) -> list[str]:
        items = [f"{self.package.name}: {reason}" for reason in self.package.warnings]
        for dependency in self.dependencies:
            items.extend(f"{dependency.name}: {reason}" for reason in dependency.warnings)
        items.extend(self.not_checked)
        return items

    @property
    def blocked(self) -> bool:
        return bool(self.blockers)


# --- the checks ------------------------------------------------------------


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def check_package(
    ecosystem: str,
    name: str,
    version: str | None,
    npm: NpmRegistry,
    pypi: PyPiRegistry,
    osv: OsvClient,
    now=None,
) -> Checked:
    """Run ShipSafe's package checks over one name at one exact version."""
    registry = npm if ecosystem == NPM else pypi
    try:
        record = registry.lookup(name, version)
    except RegistryUnavailable as error:
        raise AddError(
            f"The {'npm' if ecosystem == NPM else 'PyPI'} registry could not be "
            "reached, so nothing was checked and nothing was installed."
        ) from error

    if not record.found:
        return Checked(
            name=name,
            ecosystem=ecosystem,
            version=version,
            found=False,
            blockers=[
                f"not found on the public {'npm' if ecosystem == NPM else 'PyPI'} "
                "registry. It may be private, or the name may be wrong."
            ],
        )

    resolved = version or record.latest_version
    if not resolved:
        raise AddError(f"The registry did not say which version of {name} is current.")
    if version is not None and record.version_exists is False:
        return Checked(
            name=name,
            ecosystem=ecosystem,
            version=version,
            found=True,
            blockers=[f"version {version} is not published on the public registry."],
        )

    checked = Checked(name=name, ecosystem=ecosystem, version=resolved, found=True)

    first_published = _parse_time(record.first_published)
    if first_published is None:
        # The age check could not run. That is reported, never read as "old
        # enough", and it stops the install rather than installing unexamined.
        raise AddError(
            f"The registry did not say when {name} was first published, so its age "
            "could not be checked. Nothing was installed."
        )
    reference = now or datetime.now(timezone.utc)
    if reference - first_published <= timedelta(days=VERY_NEW_DAYS):
        checked.warnings.append(
            f"first published on {first_published.date().isoformat()}, within the "
            f"last {VERY_NEW_DAYS} days. This is a warning, not proof of a problem."
        )

    similar = similar_popular_name(ecosystem, name)
    if similar:
        checked.warnings.append(
            f"the name is close to the popular package {similar}. "
            "This is a warning, not proof of a problem."
        )

    if record.has_install_script:
        checked.warnings.append(
            "this version runs an install script, which executes code on this "
            "machine. ShipSafe installs with scripts disabled unless you pass "
            "--allow-scripts."
        )

    _add_advisories(checked, osv)
    return checked


def _add_advisories(checked: Checked, osv: OsvClient) -> None:
    """Block on any published advisory for this exact version."""
    ecosystem = "npm" if checked.ecosystem == NPM else "PyPI"
    try:
        identifiers = osv.query_batch(
            [{"package": {"name": checked.name, "ecosystem": ecosystem}, "version": checked.version}]
        )
    except RegistryUnavailable as error:
        raise AddError(
            "The OSV advisory service could not be reached, so known "
            "vulnerabilities were not checked and nothing was installed."
        ) from error

    for identifier in identifiers[0][:25]:
        try:
            advisory = osv.advisory(identifier)
        except RegistryUnavailable as error:
            raise AddError(
                "An advisory could not be read from OSV, so known vulnerabilities "
                "were not fully checked and nothing was installed."
            ) from error
        severity = advisory.severity if advisory.severity in ADVISORY_SEVERITIES else "unknown"
        summary = advisory.summary or "No summary was published for this advisory."
        fixed = _first_fixed_version(identifier, osv)
        remedy = (
            f" Fixed in {fixed}." if fixed else " No fixed version is published."
        )
        checked.advisories.append(f"{advisory.identifier} ({severity}): {summary}")
        checked.blockers.append(
            f"a published advisory applies to {checked.version}: {advisory.identifier} "
            f"({severity}) {summary}{remedy} {advisory.reference or ''}".strip()
        )


def _first_fixed_version(identifier: str, osv: OsvClient) -> str | None:
    """The first version OSV lists as fixing this advisory, when it lists one.

    This is read from the advisory's own affected ranges, so the suggested
    version is one the advisory database published, not a guess.
    """
    try:
        document = osv.advisory_document(identifier)
    except RegistryUnavailable:
        return None
    affected = document.get("affected") if isinstance(document, dict) else None
    if not isinstance(affected, list):
        return None
    for entry in affected:
        if not isinstance(entry, dict):
            continue
        for range_entry in entry.get("ranges") or []:
            if not isinstance(range_entry, dict):
                continue
            for event in range_entry.get("events") or []:
                if not isinstance(event, dict):
                    continue
                fixed = event.get("fixed")
                if isinstance(fixed, str) and fixed:
                    return fixed
    return None


def dependency_names(
    ecosystem: str, name: str, version: str, npm: NpmRegistry, pypi: PyPiRegistry
) -> tuple[list[tuple[str, str | None]], list[str], list[str]]:
    """The direct dependencies of one exact version, and what could not be read.

    Dependency ranges are not resolved here: ShipSafe checks the registry's own
    declared dependencies by name, and says so when a range means a specific
    version was not checked.

    The third list is what ShipSafe chose not to check and says so; the second
    is what it tried to check and could not.
    """
    if ecosystem == NPM:
        try:
            record = npm.document(name)
        except RegistryUnavailable as error:
            raise AddError(
                f"The npm registry could not be reached, so the dependencies of "
                f"{name} were not checked."
            ) from error
        return _npm_dependencies(record, version)

    try:
        record = pypi.document(name, version)
    except RegistryUnavailable as error:
        raise AddError(
            f"PyPI could not be reached, so the dependencies of {name} were not checked."
        ) from error
    return _pypi_dependencies(record, version)


def _npm_dependencies(
    document: Any, version: str
) -> tuple[list[tuple[str, str | None]], list[str], list[str]]:
    """Read the dependencies npm would install for one version.

    ``dependencies`` and ``optionalDependencies`` are both installed, so both
    are checked. ``peerDependencies`` are not read: whether npm installs them
    depends on the project, so they are reported as not checked rather than
    guessed at.
    """
    names: list[tuple[str, str | None]] = []
    unreadable: list[str] = []
    not_checked: list[str] = []
    if not isinstance(document, dict):
        return names, ["the registry answered with an unexpected shape"], not_checked
    versions = document.get("versions")
    entry = versions.get(version) if isinstance(versions, dict) else None
    if not isinstance(entry, dict):
        return names, [f"version {version} was not in the registry document"], not_checked

    declared: dict[str, Any] = {}
    for section in ("dependencies", "optionalDependencies"):
        entries = entry.get(section)
        if isinstance(entries, dict):
            declared.update(entries)

    peers = entry.get("peerDependencies")
    if isinstance(peers, dict) and peers:
        not_checked.append(
            f"{len(peers)} peer dependencies were not checked, because whether npm "
            "installs them depends on this project"
        )

    for dependency, spec in list(declared.items())[:MAX_DEPENDENCIES_CHECKED]:
        if not isinstance(dependency, str) or not NPM_NAME.match(dependency):
            unreadable.append(f"{dependency} is not a registry name")
            continue
        exact = spec if isinstance(spec, str) and EXACT_NPM_VERSION.match(spec.strip()) else None
        names.append((dependency, exact))
    if len(declared) > MAX_DEPENDENCIES_CHECKED:
        unreadable.append(
            f"only the first {MAX_DEPENDENCIES_CHECKED} dependencies were checked"
        )
    return names, unreadable, not_checked


def _pypi_dependencies(
    document: Any, version: str
) -> tuple[list[tuple[str, str | None]], list[str], list[str]]:
    names: list[tuple[str, str | None]] = []
    unreadable: list[str] = []
    not_checked: list[str] = []
    if not isinstance(document, dict):
        return names, ["the registry answered with an unexpected shape"], not_checked
    info = document.get("info")
    if not isinstance(info, dict) or info.get("version") != version:
        return names, [f"version {version} was not in the registry document"], not_checked
    requires = info.get("requires_dist")
    if not isinstance(requires, list):
        return names, [], not_checked
    for requirement in requires[:MAX_DEPENDENCIES_CHECKED]:
        if not isinstance(requirement, str):
            continue
        if ";" in requirement:
            # An environment marker decides whether it is installed at all.
            marker = requirement.split(";", 1)[1].strip()
            if "extra ==" in marker or "extra==" in marker:
                continue
        match = REQUIREMENT_LINE.match(requirement.split(";")[0].strip())
        if not match:
            unreadable.append(f"{requirement} could not be read")
            continue
        name = normalise_pypi_name(match.group("name"))
        if not PYPI_NAME.match(name):
            unreadable.append(f"{requirement} is not a registry name")
            continue
        spec = (match.group("spec") or "").strip()
        exact = spec[2:].strip() if spec.startswith("==") else None
        if exact is not None and not VERSION.match(exact):
            exact = None
        names.append((name, exact))
    if len(requires) > MAX_DEPENDENCIES_CHECKED:
        unreadable.append(
            f"only the first {MAX_DEPENDENCIES_CHECKED} dependencies were checked"
        )
    return names, unreadable, not_checked


# --- the plan --------------------------------------------------------------


def build_plan(
    request: Request,
    npm: NpmRegistry,
    pypi: PyPiRegistry,
    osv: OsvClient,
    now=None,
) -> Plan:
    """Check the package and its direct dependencies before anything is installed."""
    package = check_package(
        request.ecosystem, request.name, request.version, npm, pypi, osv, now=now
    )
    plan = Plan(ecosystem=request.ecosystem, project=request.project, package=package)
    if not package.found or package.blockers or package.version is None:
        # A blocked package is not resolved further: nothing about it is installed.
        return plan

    dependencies, unreadable, not_checked = dependency_names(
        request.ecosystem, package.name, package.version, npm, pypi
    )
    plan.unchecked.extend(f"{package.name}: {reason}" for reason in unreadable)
    plan.not_checked.extend(f"{package.name}: {reason}" for reason in not_checked)
    seen = {package.name.lower()}
    for name, version in dependencies:
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        if version is None:
            plan.ranged_dependencies.append(name)
        if len(plan.dependencies) >= MAX_DEPENDENCIES_CHECKED:
            plan.unchecked.append("the remaining dependencies were not checked.")
            break
        try:
            plan.dependencies.append(
                check_package(request.ecosystem, name, version, npm, pypi, osv, now=now)
            )
        except AddError as error:
            plan.unchecked.append(f"{name}: {error}")
            plan.resolution_failed = True
    return plan


def describe(plan: Plan) -> list[str]:
    """What ShipSafe found, printed before anything is installed."""
    package = plan.package
    lines = [
        f"ShipSafe checked {package.name} {package.version or '(no version)'} "
        f"from the public {'npm' if plan.ecosystem == NPM else 'PyPI'} registry."
    ]
    if not package.found:
        lines.append("  Not found on the public registry.")
    for advisory in package.advisories:
        lines.append(f"  Advisory: {advisory}")
    for warning in package.warnings:
        lines.append(f"  Warning: {warning}")
    for reason in package.unchecked:
        lines.append(f"  Not checked: {reason}")

    if not package.found or package.blockers:
        # Nothing about a blocked package is resolved further, so nothing may
        # be claimed about its dependencies.
        lines.append("  Dependencies: not checked, because this package is not being installed.")
    elif plan.dependencies:
        lines.append(f"  Dependencies checked ({len(plan.dependencies)}):")
        for dependency in plan.dependencies:
            state = dependency.version or "latest"
            detail = []
            if not dependency.found:
                detail.append("not found on the public registry")
            detail.extend(f"advisory {item.split(' ')[0]}" for item in dependency.advisories)
            detail.extend(dependency.warnings)
            lines.append(
                f"    {dependency.name} {state}"
                + (f" - {'; '.join(detail)}" if detail else " - nothing to report")
            )
        if plan.ranged_dependencies:
            lines.append(
                "  A dependency declared with a version range was checked at the "
                "version the registry currently calls latest."
            )
    elif plan.unchecked:
        lines.append("  Dependencies: not checked.")
    else:
        lines.append("  Dependencies: this version declares none.")

    for reason in plan.unchecked:
        lines.append(f"  Not checked: {reason}")
    for reason in plan.not_checked:
        lines.append(f"  Not checked: {reason}")
    if plan.dependencies and not plan.unchecked:
        lines.append(
            "  Only the direct dependencies were checked. Their own dependencies "
            "were not checked."
        )
    return lines


# --- installing ------------------------------------------------------------


def install_command(request: Request, version: str) -> list[str]:
    """The install command as an argument array. No shell is ever involved."""
    if request.ecosystem == NPM:
        command = [
            "npm",
            "install",
            "--save-exact",
            "--no-fund",
            "--no-audit",
            f"{request.name}@{version}",
        ]
        if not request.allow_scripts:
            # Install scripts run code from the package on this machine.
            command.append("--ignore-scripts")
        return command
    return [
        *pip_prefix(request.project),
        "install",
        "--disable-pip-version-check",
        f"{request.name}=={version}",
    ]


def pip_prefix(project: Path) -> list[str]:
    """How pip is invoked for this project, never ShipSafe's own environment.

    Order of preference: an activated virtual environment the user is standing
    in, then a ``.venv`` or ``venv`` inside the project, then a plain ``pip``
    on ``PATH``. ShipSafe's own interpreter is never used, because that would
    install into ShipSafe instead of the user's project.
    """
    environment = os.environ
    virtual_env = environment.get("VIRTUAL_ENV")
    if virtual_env:
        candidate = Path(virtual_env) / "bin" / "python"
        if candidate.is_file():
            return [str(candidate), "-m", "pip"]

    for name in (".venv", "venv"):
        candidate = project / name / "bin" / "python"
        if candidate.is_file():
            return [str(candidate), "-m", "pip"]

    raise AddError(
        "No virtual environment was found for this project, so ShipSafe cannot "
        "tell where pip would install. Create one (python -m venv .venv) or "
        "activate it, then run this command again. Nothing was installed."
    )


def _pip_target_is_shipsafe(project: Path) -> bool:
    """True when the chosen pip belongs to the environment ShipSafe runs from."""
    try:
        prefix = pip_prefix(project)
    except AddError:
        return False  # the missing-environment message is the useful one
    chosen = os.path.abspath(prefix[0])
    if chosen == os.path.abspath(sys.executable):
        return True
    if prefix[0] == sys.executable:
        return True
    # A virtual environment's interpreter is a symlink to the base Python, so
    # resolving it would collapse every environment into one path. The
    # environment is identified by the directory above ``bin`` instead.
    chosen_environment = Path(chosen).parent.parent
    return chosen_environment == Path(os.path.abspath(sys.prefix))


def project_environment(request: Request) -> dict[str, str]:
    """The environment the installer runs in.

    Two things are pinned here, both found during an attacker review.

    **The registry.** ShipSafe checked a package against the public npm
    registry or PyPI, so the installer must fetch from the same place. A
    project ``.npmrc``, a user ``.npmrc`` or a ``pip.conf`` can point the
    installer somewhere else, which would install a different package from the
    one that was checked. ``NPM_CONFIG_REGISTRY`` and ``PIP_INDEX_URL`` are
    environment variables, and an environment variable outranks both a project
    and a user configuration file, so setting them pins the registry. The user
    configuration files are switched off as well.

    **Install scripts.** ``NPM_CONFIG_IGNORE_SCRIPTS`` is set as well as the
    flag, so a project ``.npmrc`` cannot switch install scripts back on. It is
    only left unset when the user passed ``--allow-scripts``, which is itself an
    explicit choice.

    The project's own configuration is otherwise left alone: this is the user's
    own project and they asked for this install.
    """
    environment = {
        key: value
        for key, value in os.environ.items()
        if key
        not in {
            "NPM_CONFIG_IGNORE_SCRIPTS",
            "NPM_CONFIG_REGISTRY",
            "npm_config_registry",
            "NPM_CONFIG_USERCONFIG",
            "npm_config_userconfig",
            "PIP_INDEX_URL",
            "PIP_CONFIG_FILE",
        }
    }
    if not environment.get("PATH"):
        environment["PATH"] = "/usr/bin:/bin"
    if not request.allow_scripts:
        environment["NPM_CONFIG_IGNORE_SCRIPTS"] = "true"
    environment["NPM_CONFIG_FUND"] = "false"
    environment["NPM_CONFIG_AUDIT"] = "false"
    # The public registries ShipSafe checked against, and nothing else.
    environment["NPM_CONFIG_REGISTRY"] = NPM_REGISTRY
    environment["NPM_CONFIG_USERCONFIG"] = os.devnull
    environment["PIP_INDEX_URL"] = f"{PYPI_REGISTRY}/simple"
    environment["PIP_CONFIG_FILE"] = os.devnull
    return environment


def run_install(request: Request, version: str) -> subprocess.CompletedProcess[bytes]:
    try:
        command = install_command(request, version)
    except AddError:
        raise
    try:
        return subprocess.run(
            command,
            cwd=str(request.project),
            env=project_environment(request),
            capture_output=True,
            timeout=INSTALL_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError as error:
        raise AddError(f"{command[0]} is not installed, so nothing was installed.") from error
    except subprocess.TimeoutExpired as error:
        raise AddError("The install took too long and was stopped.") from error


# --- the command -----------------------------------------------------------


@dataclass
class AddResult:
    exit_code: int
    lines: list[str]
    installed: bool = False


def confirm(lines: Sequence[str], assume_yes: bool) -> bool:
    """Ask once. An empty answer, or anything but yes, means no."""
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        return False
    sys.stdout.write("\n".join(lines) + "\nInstall anyway? Type yes to continue: ")
    sys.stdout.flush()
    answer = sys.stdin.readline().strip().lower()
    return answer in {"y", "yes"}


def add(
    request: Request,
    npm: NpmRegistry | None = None,
    pypi: PyPiRegistry | None = None,
    osv: OsvClient | None = None,
    installer: Callable[[Request, str], subprocess.CompletedProcess[bytes]] | None = None,
    now=None,
) -> AddResult:
    """Check a package and install the exact version that was checked."""
    npm = npm or NpmRegistry()
    pypi = pypi or PyPiRegistry()
    osv = osv or OsvClient()
    installer = installer or run_install

    try:
        plan = build_plan(request, npm, pypi, osv, now=now)
    except AddError as error:
        return AddResult(
            EXIT_NOT_INSTALLED,
            [f"shipsafe: {error}", "Nothing was installed."],
        )

    lines = describe(plan)

    if plan.blocked:
        lines.append("")
        lines.append("ShipSafe did not install this package:")
        lines.extend(f"  - {reason}" for reason in plan.blockers)
        return AddResult(EXIT_BLOCKED, lines)

    if plan.unchecked:
        lines.append("")
        lines.append(
            "Some checks did not run, so this package is not fully checked. "
            "Nothing was installed."
        )
        return AddResult(EXIT_NOT_INSTALLED, lines)

    version = plan.package.version
    assert version is not None  # a found, unblocked package always has one

    if plan.warnings:
        lines.append("")
        lines.append("ShipSafe found warnings:")
        lines.extend(f"  - {warning}" for warning in plan.warnings)

    try:
        command = install_command(request, version)
    except AddError as error:
        return AddResult(EXIT_NOT_INSTALLED, [f"shipsafe: {error}"])
    lines.append("")
    lines.append(f"Would install the exact version that was checked: {plan.package.name} {version}")
    lines.append("  " + " ".join(command))

    if request.dry_run:
        lines.append("Nothing was installed, because --dry-run was given.")
        return AddResult(EXIT_NOT_INSTALLED, lines)

    if request.ecosystem == PYPI and _pip_target_is_shipsafe(request.project):
        # Installing into a Python environment ShipSafe itself runs from would
        # change the tool doing the checking. That is refused outright.
        return AddResult(
            EXIT_NOT_INSTALLED,
            [
                *lines,
                "ShipSafe would install into the Python environment it is running "
                "from, which would change ShipSafe itself. Create a virtual "
                "environment in this project (python -m venv .venv) and run the "
                "command again. Nothing was installed.",
            ],
        )

    if not confirm(lines, request.assume_yes):
        return AddResult(EXIT_NOT_INSTALLED, [*lines, "Nothing was installed."])

    try:
        completed = installer(request, version)
    except AddError as error:
        return AddResult(EXIT_NOT_INSTALLED, [f"shipsafe: {error}"])

    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip().splitlines()
        tail = detail[-1] if detail else "the installer reported no detail"
        return AddResult(
            EXIT_NOT_INSTALLED,
            [f"shipsafe: the install failed with exit code {completed.returncode}: {tail}"],
        )

    return AddResult(
        EXIT_INSTALLED,
        [*lines, f"shipsafe: installed {plan.package.name} {version}."],
        installed=True,
    )
