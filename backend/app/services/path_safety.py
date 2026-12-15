"""Reject both symlinks and Windows directory junctions in managed storage."""

from pathlib import Path
import re

_REPARSE_POINT = 0x0400


def linked(path):
    candidate = Path(path)
    if candidate.is_symlink():
        return True
    # Path.is_junction() was added after Python 3.11. Keep the runtime
    # compatible with the project's supported interpreters without weakening
    # the check when the method is available.
    is_junction = getattr(candidate, "is_junction", None)
    if is_junction is not None:
        return bool(is_junction())
    try:
        return bool(getattr(candidate.lstat(), "st_file_attributes", 0) & _REPARSE_POINT)
    except OSError:
        return False


def safe_name(name):
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f\x7f]', '_', name)
    name = re.sub(r'^\.|\.{2,}', '_', name)
    if re.match(r'^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])\.', name, re.I):
        name = '_' + name
    return name
