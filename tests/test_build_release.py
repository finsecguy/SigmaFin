"""Release bundle checks. They run offline and build a real bundle in a temporary folder."""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_release  # noqa: E402

CHANGELOG = """# Changelog

## [Unreleased]

## [1.2.0] - 2026-12-05

### Added

- Thing.

## [1.1.0] - 2026-11-01

### Fixed

- Other thing.
"""


def test_notes_are_only_that_version():
    notes = build_release.release_notes("1.2.0", CHANGELOG)
    assert "Thing." in notes and "Other thing." not in notes and "## [" not in notes


def test_last_section_is_found():
    assert "Other thing." in build_release.release_notes("1.1.0", CHANGELOG)


def test_missing_or_empty_version_fails():
    with pytest.raises(ValueError):
        build_release.release_notes("9.9.9", CHANGELOG)
    with pytest.raises(ValueError):
        build_release.release_notes("1.0.0", "## [1.0.0] - 2026-01-01\n\n## [0.9.0] - 2025-01-01\n- x\n")


def test_current_changelog_top_version_has_notes():
    text = build_release.CHANGELOG.read_text(encoding="utf-8")
    import re

    top = re.search(r"^## \[(\d+\.\d+\.\d+)\]", text, flags=re.M).group(1)
    assert build_release.release_notes(top, text).strip()


def test_bundle_contains_queries_and_checksum(tmp_path):
    text = build_release.CHANGELOG.read_text(encoding="utf-8")
    import re

    version = re.search(r"^## \[(\d+\.\d+\.\d+)\]", text, flags=re.M).group(1)
    archive = build_release.build(version, tmp_path / "release")
    names = zipfile.ZipFile(archive).namelist()
    prefix = f"sigmafin-{version}/"
    for required in ("BUNDLE.md", "LICENSE", "docs/splunk-results.md",
                     "docs/handwritten/erp_vendor_created_and_payment_approved_by_same_user.spl"):
        assert prefix + required in names
    assert any(n.startswith(prefix + "spl/") and n.endswith(".spl") for n in names)
    assert any(n.startswith(prefix + "kql/") and n.endswith(".kql") for n in names)
    assert any(n.startswith(prefix + "rules/") and n.endswith(".yml") for n in names)
    sums = (tmp_path / "release" / "SHA256SUMS").read_text()
    assert archive.name in sums


def test_bad_version_rejected(tmp_path):
    with pytest.raises(ValueError):
        build_release.build("v1", tmp_path / "r")
