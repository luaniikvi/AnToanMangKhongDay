"""Reject both symlinks and Windows directory junctions in managed storage."""

from pathlib import Path


def linked(path):
    candidate = Path(path)
    if candidate.is_symlink():
        return True
    # Path.is_junction() was added after Python 3.11. Keep the runtime
    # compatible with the project's supported interpreters without weakening
    # the check when the method is available.
    is_junction = getattr(candidate, "is_junction", None)
    return bool(is_junction and is_junction())
