"""OS lock: a runtime directory cannot be owned by two server processes."""

import os
from pathlib import Path

from .errors import ServiceError


class ProcessLock:
    def __init__(self, root: Path):
        self.root = root
        self.file = None

    def acquire(self):
        self.root.mkdir(parents=True, exist_ok=True)
        handle = (self.root / ".server.lock").open("a+b")
        if handle.tell() == 0:
            handle.write(b"1")
            handle.flush()
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            raise ServiceError("runtime_in_use", "Another server owns this runtime. Use one Uvicorn worker, without reload.", 409) from exc
        self.file = handle

    def close(self):
        if self.file is not None:
            if os.name == "nt":
                import msvcrt
                self.file.seek(0)
                msvcrt.locking(self.file.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.file.fileno(), fcntl.LOCK_UN)
            self.file.close()
            self.file = None
