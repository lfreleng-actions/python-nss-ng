# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Tests for scripts/build_backend.py, the project's build backend.

The backend is meson-python plus two hooks that report the metadata
without a build. A build needs the NSS and NSPR development files; the
hooks must not, or ``uv lock`` fails wherever those files are absent.
The tests set ``PYTHON_NSS_NG_VERSION``, the override that
``scripts/meson-version.py`` reads first, so that they need no git
history either.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tomllib
from email.parser import BytesParser
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from email.message import Message
    from types import ModuleType

# The backend imports meson-python, which the test and dev extras
# install; a run without it has no backend to test
mesonpy = pytest.importorskip("mesonpy")

ROOT = Path(__file__).resolve().parent.parent
BACKEND = ROOT / "scripts" / "build_backend.py"
OVERRIDE = "PYTHON_NSS_NG_VERSION"
PASSED_THROUGH = (
    "build_editable",
    "build_sdist",
    "build_wheel",
    "get_requires_for_build_editable",
    "get_requires_for_build_sdist",
    "get_requires_for_build_wheel",
)
HOOKS = ("prepare_metadata_for_build_wheel", "prepare_metadata_for_build_editable")


def load_backend() -> ModuleType:
    """Load the backend by path, as a build front end's backend-path would."""
    spec = importlib.util.spec_from_file_location("build_backend", BACKEND)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_metadata(directory: Path, name: str) -> tuple[bytes, Message]:
    """Return METADATA from the dist-info directory a hook wrote, raw and parsed."""
    raw = (directory / name / "METADATA").read_bytes()
    return raw, BytesParser().parsebytes(raw)


def test_pyproject_names_the_wrapper() -> None:
    """Build front ends load the wrapper, and still install meson-python."""
    build_system = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "build-system"
    ]
    assert build_system["build-backend"] == "build_backend"
    assert build_system["backend-path"] == ["scripts"]
    assert any(r.startswith("meson-python") for r in build_system["requires"])


def test_builds_pass_through_to_meson_python() -> None:
    """Every hook that builds or lists requirements is meson-python's own."""
    backend = load_backend()
    for name in PASSED_THROUGH:
        assert getattr(backend, name) is getattr(mesonpy, name), name


@pytest.mark.parametrize("hook", HOOKS)
def test_metadata_hook_reports_name_and_version(
    hook: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A hook writes METADATA under the directory name it returns."""
    monkeypatch.setenv(OVERRIDE, "9.8.7")
    name = getattr(load_backend(), hook)(str(tmp_path))
    assert name == "python_nss_ng-9.8.7.dist-info"
    assert [path.name for path in tmp_path.iterdir()] == [name]
    _, metadata = read_metadata(tmp_path, name)
    assert metadata["Name"] == "python-nss-ng"
    assert metadata["Version"] == "9.8.7"


def test_metadata_carries_what_a_resolver_asks_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Python requirement and the extras come from pyproject.toml."""
    monkeypatch.setenv(OVERRIDE, "9.8.7")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    name = load_backend().prepare_metadata_for_build_wheel(str(tmp_path))
    _, metadata = read_metadata(tmp_path, name)
    assert metadata["Requires-Python"] == project["requires-python"]
    assert set(metadata.get_all("Provides-Extra", [])) == set(project["optional-dependencies"])
    assert metadata.get_all("Requires-Dist")


def test_version_is_normalised_as_meson_python_normalises_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """meson-python passes the version through packaging; so do the hooks."""
    monkeypatch.setenv(OVERRIDE, "1.0.0-rc1")
    name = load_backend().prepare_metadata_for_build_wheel(str(tmp_path))
    assert name == "python_nss_ng-1.0.0rc1.dist-info"
    _, metadata = read_metadata(tmp_path, name)
    assert metadata["Version"] == "1.0.0rc1"


def test_wheel_and_editable_hooks_write_the_same_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An editable install reports the metadata a wheel would."""
    monkeypatch.setenv(OVERRIDE, "9.8.7")
    backend = load_backend()
    written = []
    for hook in HOOKS:
        target = tmp_path / hook
        target.mkdir()
        raw, _ = read_metadata(target, getattr(backend, hook)(str(target)))
        written.append(raw)
    assert written[0] == written[1]


def test_other_dynamic_field_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only the version can be had without a build; the hook guesses at no other."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "pyproject.toml").write_text(
        '[project]\nname = "example"\ndynamic = ["version", "license"]\n',
        encoding="utf-8",
    )
    backend = load_backend()
    monkeypatch.setattr(backend, "ROOT", project)
    target = tmp_path / "metadata"
    with pytest.raises(RuntimeError, match="license"):
        backend.prepare_metadata_for_build_wheel(str(target))
    assert not target.exists()


def test_metadata_hook_runs_no_build_tool(tmp_path: Path) -> None:
    """With nothing on PATH, no meson, ninja, compiler or pkg-config can run."""
    code = (
        "import importlib.util, sys\n"
        "spec = importlib.util.spec_from_file_location('build_backend', sys.argv[1])\n"
        "module = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(module)\n"
        "print(module.prepare_metadata_for_build_editable(sys.argv[2]))\n"
    )
    env = {**os.environ, "PATH": "", OVERRIDE: "9.8.7"}
    result = subprocess.run(
        [sys.executable, "-c", code, str(BACKEND), str(tmp_path)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / result.stdout.strip() / "METADATA").is_file()
