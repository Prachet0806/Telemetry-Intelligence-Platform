"""Cache a config loader until its file changes on disk.

The API and dashboard run for days; ``lru_cache`` kept serving the config they
started with, so an edit to severity thresholds needed a restart to take effect.
"""

from __future__ import annotations

from functools import wraps
from pathlib import Path


def reload_on_change(path: Path):
    def decorate(load):
        state: dict = {}

        @wraps(load)
        def wrapper():
            try:
                stamp = path.stat().st_mtime_ns
            except OSError:
                stamp = None  # missing file: the loader decides what that means
            if "value" not in state or state["stamp"] != stamp:
                state["value"] = load()  # an exception leaves the old cache untouched
                state["stamp"] = stamp
            return state["value"]

        return wrapper

    return decorate
