"""Read-only Windows-first TShark execution with bounded pipes and cleanup.

Offline dissection only. No interface, elevation or capture action.
Npcap is not needed to read a file. Tool failures never diagnose a driver.
"""

from collections import deque
from contextlib import closing, contextmanager
from tempfile import TemporaryDirectory

from ..config import PROJECT_ROOT
import os
from pathlib import Path
import queue
import re
import shutil
import subprocess
import threading
import time
from typing import Iterator

from .analysis_errors import CaptureToolError
from .analysis_types import AnalysisConfig, check_cancel
from .awid_mapping import required_fields, schema_document
from .frame_view import EXTRA
from .network_fields import NETWORK_FIELDS, NETWORK_REQUIRED


METADATA_FIELDS = {
    "frame.number": "FT_UINT32", "frame.time_epoch": "FT_ABSOLUTE_TIME",
    "frame.encap_type": "FT_INT16", "wlan.fc.type": "FT_UINT8",
    "_ws.malformed": "PROTOCOL",
}


def find_tshark(explicit: str | Path | None = None) -> Path:
    if explicit is not None:
        candidates = [Path(explicit)]
    else:
        candidates = [Path(value) for value in (
            os.environ.get("WIFI_SENTINEL_TSHARK"), shutil.which("tshark"),
            r"D:\Wireshark\tshark.exe", r"C:\Program Files\Wireshark\tshark.exe",
        ) if value]
    for path in candidates:
        try:
            if path.is_file():
                return path.resolve()
        except OSError:
            # Optional search locations can be on absent/unreadable volumes.
            continue
    raise CaptureToolError("missing_tshark", "TShark executable not found; pass --tshark or WIFI_SENTINEL_TSHARK. No Npcap/adapter conclusion can be drawn.")


def process_lines(args: list[str], config: AnalysisConfig,
                  cancel: threading.Event | None = None, *, env=None, pass_fds=(), wanted=None) -> Iterator[str]:
    """Backpressure: <=8 lines, each <=max_line_bytes; stderr ring <=16 KiB.

    Readers use short queue waits so cancellation/early close can always drain
    and terminate the child. The owning generator must be closed by consumers.
    """
    check_cancel(cancel)
    try:
        child = subprocess.Popen(
            args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            shell=False, env=env, pass_fds=pass_fds, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except OSError as exc:
        raise CaptureToolError("tool_start", f"Cannot start TShark: {exc}") from exc
    assert child.stdout is not None and child.stderr is not None
    output = queue.Queue(maxsize=8)
    stopped = threading.Event()
    diagnostic = deque(maxlen=16)

    def put(value):
        while not stopped.is_set():
            try:
                output.put(value, timeout=0.05)
                return
            except queue.Full:
                continue

    def read_output():
        try:
            while not stopped.is_set():
                line = child.stdout.readline(config.max_line_bytes + 1)
                if not line:
                    break
                if len(line) > config.max_line_bytes:
                    put(CaptureToolError("tool_output_limit", "TShark emitted an overlong record"))
                    return
                # -G fields has hundreds of thousands of unused rows. Filter
                # before crossing the bounded thread queue.
                if wanted is not None:
                    parts = line.split(b"\t", 3)
                    if len(parts) < 3 or parts[2].rstrip(b"\r\n") not in wanted:
                        continue
                put(line)
        except (OSError, ValueError) as exc:
            if not stopped.is_set():
                put(CaptureToolError("tool_read", f"Cannot read TShark output: {exc}"))
        finally:
            put(None)

    def read_error():
        try:
            while not stopped.is_set():
                part = child.stderr.read(1024)
                if not part:
                    break
                diagnostic.append(part)
        except (OSError, ValueError):
            pass

    readers = [threading.Thread(target=read_output, name="tshark-stdout", daemon=True),
               threading.Thread(target=read_error, name="tshark-stderr", daemon=True)]
    for reader in readers:
        reader.start()
    started = last_output = time.monotonic()
    try:
        while True:
            check_cancel(cancel)
            now = time.monotonic()
            if now - started > config.tool_timeout_seconds or now - last_output > config.tool_idle_seconds:
                raise CaptureToolError("tool_timeout", "TShark exceeded the configured total/idle timeout; process terminated")
            try:
                part = output.get(timeout=0.05)
            except queue.Empty:
                continue
            if part is None:
                break
            if isinstance(part, Exception):
                raise part
            last_output = time.monotonic()
            try:
                yield part.decode("utf-8").rstrip("\r\n")
            except UnicodeError as exc:
                raise CaptureToolError("tool_encoding", "TShark output is not valid UTF-8") from exc
            # Consumer/model work is not a stalled TShark output pipe.
            last_output = time.monotonic()
        try:
            remaining = min(config.tool_idle_seconds, config.tool_timeout_seconds - (time.monotonic() - started))
            code = child.wait(timeout=max(0.001, remaining))
        except subprocess.TimeoutExpired as exc:
            raise CaptureToolError("tool_timeout", "TShark did not exit after closing stdout") from exc
        readers[1].join(timeout=1)
        if code:
            if pass_fds:
                raise CaptureToolError("decryption_failed", "TShark không đọc được phiên đã cấp quyền.")
            evidence = b"".join(diagnostic).decode("utf-8", errors="replace")[-16 * 1024:]
            raise CaptureToolError("tool_failed", f"TShark exit {code}: {evidence}")
    finally:
        stopped.set()
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)
        for reader in readers:
            reader.join(timeout=2)
        child.stdout.close()
        child.stderr.close()


@contextmanager
def plain_profile():
    """Do not inherit personal Wireshark secrets or external key log settings."""
    root = PROJECT_ROOT / "work"
    root.mkdir(mode=0o700, exist_ok=True)
    with TemporaryDirectory(prefix=".dissect-", dir=root) as folder:
        env = {k:v for k,v in os.environ.items() if k.upper() in {
            "PATH","SYSTEMROOT","WINDIR","COMSPEC","LANG","LC_ALL","PATHEXT","PROCESSOR_ARCHITECTURE",
        }}
        for k in ("WIRESHARK_CONFIG_DIR","HOME","APPDATA","USERPROFILE","XDG_CONFIG_HOME","XDG_DATA_HOME","TEMP","TMP","TMPDIR"):
            env[k] = folder
        yield {"env":env}


class TShark:
    """Probe required field types once per wrapper, not once per packet/chunk."""

    def __init__(self, path: str | Path | None = None, config: AnalysisConfig | None = None):
        self.path = find_tshark(path)
        self.config = config or AnalysisConfig()
        self._lock = threading.Lock()
        self._probe = None
        self._fingerprint = None
        self._optional = ()

    def probe(self, mapping: tuple[dict, ...], cancel=None) -> dict:
        with self._lock:
            stat = self.path.stat()
            fingerprint = (stat.st_size, stat.st_mtime_ns)
            required = required_fields(mapping)
            required.update(METADATA_FIELDS)
            required.update(NETWORK_REQUIRED)
            if not mapping:
                required.pop("wlan.fc.type")
            key = (fingerprint, tuple(sorted(required.items())))
            if self._probe is not None and key == self._fingerprint:
                return dict(self._probe)
            version_lines = []
            with closing(process_lines([str(self.path), "-v"], self.config, cancel)) as lines:
                for line in lines:
                    if sum(map(len, version_lines)) + len(line) > 64 * 1024:
                        raise CaptureToolError("tool_output_limit", "TShark version output exceeds 64 KiB")
                    version_lines.append(line)
            match = re.search(r"TShark[^\n]*?\b(\d+)\.(\d+)\.(\d+)", "\n".join(version_lines))
            series = schema_document()["tshark_version_series"]
            if match is None or (mapping and list(map(int, match.groups()[:2])) not in ([4, 4], [4, 6], series)):
                raise CaptureToolError("unsupported_tshark", "TShark 4.4.x, 4.6.x or 5.0.x is required")
            observed = {}
            optional = set()
            wanted = {n.encode() for n in set(required) | set(EXTRA) | NETWORK_FIELDS}
            with closing(process_lines([str(self.path), "-G", "fields"], self.config, cancel, wanted=wanted)) as lines:
                for line in lines:
                    parts = line.split("\t")
                    if len(parts) > 3 and parts[0] == "F" and (EXTRA.get(parts[2]) == parts[3] or parts[2] in NETWORK_FIELDS):
                        optional.add(parts[2])
                    if len(parts) >= 3 and parts[0] == "P" and parts[2] in required:
                        observed[parts[2]] = "PROTOCOL"
                    if len(parts) > 3 and parts[0] == "F" and parts[2] in required:
                        if parts[2] in observed and observed[parts[2]] != parts[3]:
                            raise CaptureToolError("field_type", f"Conflicting TShark type for {parts[2]}")
                        observed[parts[2]] = parts[3]
            problems = [f"{name}: expected {kind}, found {observed.get(name, 'MISSING')}"
                        for name, kind in required.items() if observed.get(name) != kind]
            if problems:
                raise CaptureToolError("field_mapping", "Unverified required fields: " + "; ".join(problems))
            self._probe = {"path": str(self.path), "version": ".".join(match.groups()),
                           "required_field_count": len(required), "mapping_status": "verified_schema_and_field_types",
                           "independent_capture_parity": "pending",
                           "awid_fields_verified": bool(mapping),
                           "unavailable_network_fields": sorted(NETWORK_FIELDS - optional)}
            self._fingerprint = key
            self._optional = tuple(sorted(optional))
            return dict(self._probe)

    def iter_fields(self, path: Path, mapping: tuple[dict, ...], cancel=None, *, profile=None):
        if not profile:
            with plain_profile() as isolated:
                yield from self.iter_fields(path, mapping, cancel, profile=isolated)
            return
        self.probe(mapping, cancel)
        names = tuple(sorted(set(METADATA_FIELDS) | set(required_fields(mapping)) | set(self._optional)))
        if not mapping and "wlan.fc.type" not in self._optional:
            names = tuple(n for n in names if n != "wlan.fc.type")
        args = [str(self.path), "-n", "-l", "-r", str(path), "-T", "fields",
                "-E", "header=n", "-E", "separator=/t", "-E", "quote=n",
                "-E", "occurrence=a", "-E", "aggregator=,",
                "-o", "tcp.relative_sequence_numbers:FALSE", "-o", "wlan.defragment:FALSE",
                "-o", "tls.keylog_file:", "-o", "wlan.enable_decryption:" + ("TRUE" if profile.get("pass_fds") else "FALSE")]
        for name in names:
            args.extend(["-e", name])
        lines = process_lines(args, self.config, cancel, **(profile or {}))
        try:
            for line in lines:
                values = line.split("\t")
                if len(values) != len(names):
                    raise CaptureToolError("tool_columns", f"TShark emitted {len(values)} fields, expected {len(names)}")
                yield dict(zip(names, values))
        finally:
            lines.close()
