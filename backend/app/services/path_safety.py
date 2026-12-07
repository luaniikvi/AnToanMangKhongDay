"""Reject both symlinks and Windows directory junctions in managed storage."""

from pathlib import Path


def linked(path):
    candidate = Path(path)
    return candidate.is_symlink() or candidate.is_junction()
