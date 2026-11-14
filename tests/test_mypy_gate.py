"""`mypy src` stays clean. The gate also runs in CI; this makes a local pytest run notice too."""

from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_mypy_src_is_clean():
    if importlib.util.find_spec("mypy") is None:
        pytest.skip("mypy is not installed (python -m pip install mypy)")
    done = subprocess.run(
        [sys.executable, "-m", "mypy", "src"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=600,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    if done.returncode != 0:
        pytest.fail(done.stdout[-3000:] + done.stderr[-1000:])


def test_mypy_src_tests_and_tools_are_clean():
    """Row `reg.mypy-tests-tools`: the gate is `mypy src tests tools`, as in the sibling projects."""
    if importlib.util.find_spec("mypy") is None:
        pytest.skip("mypy is not installed (python -m pip install mypy)")
    done = subprocess.run(
        [sys.executable, "-m", "mypy", "src", "tests", "tools"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=600,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    if done.returncode != 0:
        pytest.fail(done.stdout[-3000:] + done.stderr[-1000:])
