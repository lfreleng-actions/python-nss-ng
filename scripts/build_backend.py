# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Build backend for python-nss-ng: meson-python, plus metadata hooks.

meson-python builds every artefact. It offers no
``prepare_metadata_for_build_*`` hook, so a tool that wants the
metadata alone has to run a build, and a build needs the NSS and NSPR
development files. ``uv lock`` is such a tool: the version is dynamic,
so it asks the backend for the metadata each time it resolves. Where
those files are absent, as in Dependabot's updater, the lock cannot
change.

The two hooks here answer without a build. They render ``METADATA``
with the class meson-python renders it with, and take the version from
``scripts/meson-version.py``, the script ``meson.build`` runs, so the
result is the ``METADATA`` of the wheel a build would produce.
"""

from __future__ import annotations

import importlib.util
import tomllib
from pathlib import Path
from typing import Any

import mesonpy
from mesonpy import (
    build_editable,
    build_sdist,
    build_wheel,
    get_requires_for_build_editable,
    get_requires_for_build_sdist,
    get_requires_for_build_wheel,
)
from packaging.version import Version

__all__ = [
    "build_editable",
    "build_sdist",
    "build_wheel",
    "get_requires_for_build_editable",
    "get_requires_for_build_sdist",
    "get_requires_for_build_wheel",
    "prepare_metadata_for_build_editable",
    "prepare_metadata_for_build_wheel",
]

# scripts/build_backend.py -> repository (or unpacked sdist) root
ROOT = Path(__file__).resolve().parent.parent


def _version() -> str:
    """Return the version ``meson.build`` gives the project.

    ``meson.build`` runs ``scripts/meson-version.py``. Its name is no
    module name, so it is loaded by path and asked directly.
    """
    script = ROOT / "scripts" / "meson-version.py"
    spec = importlib.util.spec_from_file_location("meson_version", script)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {script}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    version: str = module.resolve_version()
    return version


def _prepare_metadata(metadata_directory: str) -> str:
    """Write ``<name>-<version>.dist-info/METADATA``; return the directory name."""
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    metadata = mesonpy.Metadata.from_pyproject(pyproject, ROOT)
    # meson-python fills each dynamic field from meson.build, which only
    # a configured build can read. The version is the one field this
    # module can supply without one, so refuse to guess at any other.
    beyond_reach = sorted(set(metadata.dynamic) - {"version"})
    if beyond_reach:
        raise RuntimeError(
            f"dynamic fields {beyond_reach} come from meson.build: "
            "scripts/build_backend.py reports the version alone without a build"
        )
    metadata.version = Version(_version())
    distinfo = f"{metadata.distribution_name}-{metadata.version}.dist-info"
    target = Path(metadata_directory) / distinfo
    target.mkdir(parents=True, exist_ok=True)
    (target / "METADATA").write_bytes(bytes(metadata.as_rfc822()))
    return distinfo


def prepare_metadata_for_build_wheel(
    metadata_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    """PEP 517 hook: the wheel's metadata, without building the wheel."""
    return _prepare_metadata(metadata_directory)


def prepare_metadata_for_build_editable(
    metadata_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    """PEP 660 hook: the editable wheel's metadata, without building it."""
    return _prepare_metadata(metadata_directory)
