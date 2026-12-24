"""Tests for manifest parsing: package.json and requirements.txt.

These tests need no network. They cover the shapes that blueprint section 3
names: npm and PyPI manifests, scoped names, and private or non-registry
sources, which must be reported as not checkable rather than as missing.
"""

from __future__ import annotations

import pytest

from app.manifests import (
    NPM,
    PYPI,
    Dependency,
    parse_manifests,
    parse_package_json,
    parse_requirements,
    normalise_pypi_name,
)


def names(result) -> list[str]:
    return [item.name for item in result.dependencies]


def by_name(result, name: str) -> Dependency:
    for item in result.dependencies:
        if item.name == name:
            return item
    raise AssertionError(f"{name} not found in {names(result)}")


# --- package.json ----------------------------------------------------------


def test_dependencies_are_read_from_every_section() -> None:
    text = """
    {
      "name": "app",
      "dependencies": {"express": "4.18.2"},
      "devDependencies": {"jest": "^29.0.0"},
      "optionalDependencies": {"fsevents": "2.3.3"},
      "peerDependencies": {"react": "18.2.0"}
    }
    """
    result = parse_package_json("package.json", text)
    assert sorted(names(result)) == ["express", "fsevents", "jest", "react"]
    assert result.parse_failed is False


def test_exact_version_is_pinned() -> None:
    result = parse_package_json("package.json", '{"dependencies": {"left-pad": "1.3.0"}}')
    assert by_name(result, "left-pad").pinned_version == "1.3.0"


@pytest.mark.parametrize(
    "spec", ["^1.2.3", "~1.2.3", ">=1.0.0", "1.x", "*", "latest", ">=1.0.0 <2.0.0"]
)
def test_range_is_not_treated_as_a_pin(spec: str) -> None:
    result = parse_package_json("package.json", '{"dependencies": {"left-pad": "%s"}}' % spec)
    assert by_name(result, "left-pad").pinned_version is None


def test_scoped_name_is_kept_and_is_resolvable() -> None:
    result = parse_package_json("package.json", '{"dependencies": {"@babel/core": "7.24.0"}}')
    dependency = by_name(result, "@babel/core")
    assert dependency.ecosystem == NPM
    assert dependency.resolvable is True
    assert dependency.pinned_version == "7.24.0"


def test_dependency_line_number_is_recorded() -> None:
    text = '{\n  "dependencies": {\n    "express": "4.18.2",\n    "left-pad": "1.3.0"\n  }\n}'
    result = parse_package_json("package.json", text)
    assert by_name(result, "express").line == 3
    assert by_name(result, "left-pad").line == 4


def test_minified_manifest_falls_back_to_line_one() -> None:
    result = parse_package_json("package.json", '{"dependencies":{"express":"4.18.2"}}')
    assert by_name(result, "express").line == 1


@pytest.mark.parametrize(
    "spec",
    [
        "git+https://github.com/owner/repo.git",
        "github:owner/repo",
        "file:../local",
        "link:../local",
        "workspace:*",
        "https://example.test/pkg.tgz",
        "owner/repo",
    ],
)
def test_non_registry_source_is_not_checked(spec: str) -> None:
    result = parse_package_json("package.json", '{"dependencies": {"thing": "%s"}}' % spec)
    dependency = by_name(result, "thing")
    assert dependency.resolvable is False
    assert dependency.skip_reason
    assert dependency.pinned_version is None


def test_npm_alias_resolves_to_the_real_package() -> None:
    result = parse_package_json(
        "package.json", '{"dependencies": {"my-left-pad": "npm:left-pad@1.3.0"}}'
    )
    dependency = by_name(result, "left-pad")
    assert dependency.resolvable is True
    assert dependency.pinned_version == "1.3.0"


def test_invalid_json_is_reported_not_raised() -> None:
    result = parse_package_json("package.json", "{not json")
    assert result.dependencies == []
    assert result.parse_failed is True
    assert any("not valid JSON" in note for note in result.notes)


def test_json_array_is_reported_not_raised() -> None:
    result = parse_package_json("package.json", "[1, 2, 3]")
    assert result.dependencies == []
    assert result.parse_failed is True


def test_wrong_types_in_a_section_are_ignored() -> None:
    result = parse_package_json(
        "package.json", '{"dependencies": "nope", "devDependencies": {"jest": 5}}'
    )
    assert result.dependencies == []


def test_empty_manifest_has_no_dependencies() -> None:
    result = parse_package_json("package.json", "{}")
    assert result.dependencies == []
    assert result.parse_failed is False


def test_invalid_npm_name_is_not_checked() -> None:
    result = parse_package_json("package.json", '{"dependencies": {"../evil": "1.0.0"}}')
    dependency = by_name(result, "../evil")
    assert dependency.resolvable is False


# --- requirements.txt ------------------------------------------------------


def test_pinned_requirement() -> None:
    result = parse_requirements("requirements.txt", "requests==2.31.0\n")
    dependency = by_name(result, "requests")
    assert dependency.ecosystem == PYPI
    assert dependency.pinned_version == "2.31.0"
    assert dependency.line == 1


def test_line_numbers_follow_the_file() -> None:
    text = "# comment\n\nrequests==2.31.0\nflask>=2.0\n"
    result = parse_requirements("requirements.txt", text)
    assert by_name(result, "requests").line == 3
    assert by_name(result, "flask").line == 4


def test_range_is_not_a_pin() -> None:
    result = parse_requirements("requirements.txt", "flask>=2.0,<3\n")
    assert by_name(result, "flask").pinned_version is None


@pytest.mark.parametrize(
    "line",
    [
        "requests",
        "requests>=2",
        "requests~=2.31",
        "requests!=2.30.0",
        "requests<3",
        "requests==2.*",
    ],
)
def test_unpinned_forms_have_no_pin(line: str) -> None:
    result = parse_requirements("requirements.txt", line + "\n")
    assert result.dependencies[0].pinned_version is None


def test_extras_and_markers_are_parsed() -> None:
    result = parse_requirements(
        "requirements.txt", 'requests[security]==2.31.0 ; python_version >= "3.8"\n'
    )
    dependency = by_name(result, "requests")
    assert dependency.pinned_version == "2.31.0"
    assert dependency.resolvable is True


def test_pep503_name_normalisation() -> None:
    assert normalise_pypi_name("Flask_Login") == "flask-login"
    assert normalise_pypi_name("zope.interface") == "zope-interface"
    result = parse_requirements("requirements.txt", "Flask_Login==1.0.0\n")
    assert names(result) == ["flask-login"]


def test_url_requirement_is_not_checked() -> None:
    result = parse_requirements(
        "requirements.txt", "thing @ https://example.test/thing-1.0.tar.gz\n"
    )
    dependency = by_name(result, "thing")
    assert dependency.resolvable is False
    assert "URL" in (dependency.skip_reason or "")


def test_private_index_marks_every_requirement_unchecked() -> None:
    text = "--index-url https://packages.example.test/simple\nrequests==2.31.0\n"
    result = parse_requirements("requirements.txt", text)
    dependency = by_name(result, "requests")
    assert dependency.resolvable is False
    assert "another package index" in (dependency.skip_reason or "")
    assert any("another package index" in note for note in result.notes)


def test_extra_index_url_is_detected() -> None:
    text = "--extra-index-url https://packages.example.test/simple\nrequests==2.31.0\n"
    result = parse_requirements("requirements.txt", text)
    assert by_name(result, "requests").resolvable is False


def test_included_requirements_file_is_not_read() -> None:
    result = parse_requirements("requirements.txt", "-r base.txt\nrequests==2.31.0\n")
    assert any("another file" in note for note in result.notes)
    assert result.parse_failed is True
    # The rest of the file is still parsed.
    assert names(result) == ["requests"]


def test_comments_and_blank_lines_are_skipped() -> None:
    text = "# a comment\n\n   \nrequests==2.31.0  # pinned\n"
    result = parse_requirements("requirements.txt", text)
    assert names(result) == ["requests"]


def test_line_continuation_is_joined() -> None:
    text = "requests==2.31.0 \\\n    --hash=sha256:abc\n"
    result = parse_requirements("requirements.txt", text)
    assert len(result.dependencies) == 1
    assert result.dependencies[0].pinned_version == "2.31.0"


def test_option_lines_are_ignored() -> None:
    text = "--no-binary :all:\n-e .\nrequests==2.31.0\n"
    result = parse_requirements("requirements.txt", text)
    assert names(result) == ["requests"]


def test_editable_install_of_a_local_path_is_not_checked() -> None:
    result = parse_requirements("requirements.txt", "-e .\n")
    assert result.dependencies == []


# --- Both manifests in a tree ---------------------------------------------


def test_parse_manifests_reads_both_formats() -> None:
    files = [
        ("package.json", '{"dependencies": {"left-pad": "1.3.0"}}'),
        ("backend/requirements.txt", "requests==2.31.0\n"),
        ("README.md", "not a manifest"),
        ("src/app.py", "print('hi')"),
    ]
    result = parse_manifests(files)
    assert sorted(names(result)) == ["left-pad", "requests"]


def test_parse_manifests_ignores_other_json_files() -> None:
    files = [("tsconfig.json", '{"dependencies": {"left-pad": "1.3.0"}}')]
    assert parse_manifests(files).dependencies == []


def test_requirements_variants_are_read() -> None:
    files = [
        ("requirements.txt", "requests==2.31.0\n"),
        ("requirements-dev.txt", "pytest==8.3.4\n"),
    ]
    result = parse_manifests(files)
    assert sorted(names(result)) == ["pytest", "requests"]


def test_notes_are_deduplicated_across_manifests() -> None:
    files = [
        ("a/requirements.txt", "-r base.txt\n"),
        ("b/requirements.txt", "-r base.txt\n"),
    ]
    result = parse_manifests(files)
    assert len([note for note in result.notes if "another file" in note]) == 1
