"""One-use authorization for an offline, prefiltered Linux capture.

The caller must select the authorized AP/station pair before opening a profile.
Only a temporal key is accepted. No passwords, long-lived key store or user
profile. Never serialize the request, this object or TShark diagnostics.
"""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import secrets
import sys
from tempfile import TemporaryDirectory
from threading import Lock, Timer
from time import monotonic
from weakref import WeakSet

from ..config import PROJECT_ROOT
from ..services.errors import ServiceError
from ..services.path_safety import linked
from .wireless import unicast

TTL_SECONDS = 120
MAX_PENDING = 8


def _unsupported():
    return ServiceError("session_key_unavailable", "Cần Linux với memfd và /proc để dùng khóa tạm.", 409)


def _invalid():
    return ServiceError("session_key_invalid", "Mã phiên không hợp lệ, đã hết hạn hoặc đã dùng.", 409)


def _wipe(value):
    value[:] = bytes(len(value))


class SessionKey:
    def __init__(self, bssid, device, key):
        self._bssid = bssid
        self._device = device
        self._secret = bytearray(key, "ascii")
        self._lock = Lock()
        self._active = None

    @property
    def scope(self):
        return {"bssid": self._bssid, "device": self._device}

    def matches(self, fields):
        if not self._secret or fields.get("wlan.fc.type") != "2":
            return False
        if fields.get("wlan.fc.protected") not in ("True", "1"):
            return False
        if (fields.get("wlan.bssid") or "").lower() != self._bssid:
            return False
        ta, ra = ((fields.get("wlan." + k) or "").lower() for k in ("ta", "ra"))
        return (ta, ra) in ((self._device, self._bssid), (self._bssid, self._device))

    @contextmanager
    def profile(self):
        work = PROJECT_ROOT / "work"
        if linked(work):
            raise _unsupported()
        work.mkdir(mode=0o700, exist_ok=True)
        with TemporaryDirectory(dir=work, prefix=".wlan-") as directory:
            folder = Path(directory)
            with self._lock:
                if not self._secret or self._active is not None:
                    raise _invalid()
                try:
                    fd = os.memfd_create("wireless-session", os.MFD_CLOEXEC)
                except (AttributeError, OSError):
                    raise _unsupported() from None
                try:
                    os.fchmod(fd, 0o600)
                    # Wireshark UAT files contain double-quoted CSV strings.
                    for part in (b'"tk","', self._secret, b'"\n'):
                        if os.write(fd, part) != len(part):
                            raise OSError("Incomplete memory record")
                    os.lseek(fd, 0, os.SEEK_SET)
                    (folder / "80211_keys").symlink_to(f"/proc/self/fd/{fd}")
                except OSError:
                    os.close(fd)
                    raise _unsupported() from None
                self._active = fd
            try:
                # Do not inherit unrelated logging, key-log, plugin or user profile settings.
                env = {
                    "PATH": os.defpath, "LANG": "C.UTF-8", "HOME": directory, "TMPDIR": directory,
                    "XDG_CONFIG_HOME": directory, "XDG_DATA_HOME": directory, "WIRESHARK_CONFIG_DIR": directory,
                }
                yield {"env": env, "pass_fds": (fd,)}
            finally:
                with self._lock:
                    try:
                        os.ftruncate(fd, 0)
                    finally:
                        os.close(fd)
                        self._active = None

    def close(self):
        with self._lock:
            _wipe(self._secret)
            self._secret.clear()
            if self._active is not None:
                os.ftruncate(self._active, 0)


class SessionKeys:
    """Pending leases expire even if no other requests arrive."""

    def __init__(self):
        self._lock = Lock()
        self._pending = {}
        self._claimed = WeakSet()
        self._closed = False

    def issue(self, *, bssid: str, device: str, key_type: str, key: str, authorized: bool):
        if authorized is not True:
            raise ServiceError("authorization_required", "Chỉ dùng khóa phiên đã được cấp quyền.", 403)
        if (sys.platform != "linux" or not hasattr(os, "memfd_create") or
                not Path("/proc/self/fd").is_dir()):
            raise _unsupported()
        if not (isinstance(bssid, str) and isinstance(device, str) and
                unicast(bssid) and unicast(device) and bssid.lower() != device.lower()):
            raise ServiceError("session_key_scope", "Cần BSSID và MAC thiết bị unicast khác nhau.")
        if key_type != "tk" or not isinstance(key, str) or not re.fullmatch(r"(?:[0-9A-Fa-f]{32}){1,2}", key):
            raise ServiceError("session_key_format", "Chỉ nhận TK 16 hoặc 32 byte dạng hex.")
        with self._lock:
            if self._closed:
                raise _invalid()
            if len(self._pending) >= MAX_PENDING:
                raise ServiceError("session_key_limit", "Đã đạt giới hạn mã chờ. Hãy đợi mã hết hạn.", 429)
            token = secrets.token_urlsafe(32)
            item = SessionKey(bssid.lower(), device.lower(), key)
            timer = Timer(TTL_SECONDS, self._expire, args=(token,))
            timer.daemon = True
            self._pending[token] = (monotonic() + TTL_SECONDS, item, timer)
            try:
                timer.start()
            except RuntimeError:
                self._pending.pop(token)
                item.close()
                raise _unsupported() from None
            return {"token": token, "expires_in": TTL_SECONDS}

    def _expire(self, token):
        with self._lock:
            value = self._pending.pop(token, None)
            if value:
                value[1].close()

    def claim(self, token: str) -> SessionKey:
        with self._lock:
            record = self._pending.pop(token, None) if isinstance(token, str) else None
            if not record:
                raise _invalid()
            deadline, item, timer = record
            timer.cancel()
            if monotonic() >= deadline:
                item.close()
                raise _invalid()
            self._claimed.add(item)
            return item

    def close(self):
        with self._lock:
            self._closed = True
            for _, item, timer in self._pending.values():
                timer.cancel()
                item.close()
            self._pending.clear()
            for item in list(self._claimed):
                item.close()
            self._claimed.clear()
