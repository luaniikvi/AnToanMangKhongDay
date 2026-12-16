"""Read-only capture diagnostics and explicit NetworkManager list refreshes.

Current link types are not proof of monitor support. Missing/unknown evidence
stays explicit. Npcap configuration and WlanHelper are read, never installed.
"""

from contextlib import closing
from copy import deepcopy
import os
from pathlib import Path
import re
import shutil
import sys
import threading
import time

from ..core.analysis_types import AnalysisConfig, check_cancel
from ..core.tshark import find_tshark, process_lines
from .errors import ServiceError


def command(args, *, limit=32768, cancel=None, idle_seconds=5):
    output = []
    try:
        config = AnalysisConfig(tool_timeout_seconds=idle_seconds + 1, tool_idle_seconds=idle_seconds, max_line_bytes=32768)
        with closing(process_lines([str(x) for x in args], config, cancel)) as lines:
            size = 0
            for line in lines:
                size += len(line.encode('utf8'))
                if size > limit: raise ServiceError('diagnostic_limit', 'Diagnostic output limit reached', 503)
                output.append(line)
        return {'ok': True, 'output': '\n'.join(output)}
    except Exception as exc:
        return {'ok': False, 'output': '\n'.join(output), 'code': getattr(exc, 'code', 'diagnostic_failed'), 'error': str(exc)[-4096:]}


def npcap_state(cancel=None):
    if os.name != 'nt': return {'applicable': False, 'platform': os.name}
    import winreg
    result = {'applicable': True, 'dot11_support': None, 'admin_only': None, 'service_running': None}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Services\npcap\Parameters') as key:
            for name, target in [('Dot11Support', 'dot11_support'), ('AdminOnly', 'admin_only')]:
                try:
                    value, kind = winreg.QueryValueEx(key, name)
                    if kind == winreg.REG_DWORD: result[target] = bool(value)
                except FileNotFoundError: pass
        result['registry_present'] = True
    except FileNotFoundError: result['registry_present'] = False
    except PermissionError: result['registry_error'] = 'permission_denied'
    system = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32'
    result['dll_present'] = (system / 'Npcap' / 'wpcap.dll').is_file()
    evidence = command([system / 'sc.exe', 'query', 'npcap'], cancel=cancel)
    result['service_evidence'] = evidence
    match = re.search(r'\bSTATE\s*:\s*(\d+)', evidence.get('output', ''))
    if match: result['service_running'] = int(match[1]) == 4
    return result


class CaptureDiagnostics:
    def __init__(self, config):
        self.config = config
        self._lock = threading.Lock()
        self._cached = None
        self._at = 0
        self._capabilities = {}
        self._generation = 0
        self._wifi_lock = threading.Lock()
        self._wifi_snapshot = None

    def connected_networks(self, include_available=False, *, refresh=False):
        # Separate from capture capabilities: an Internet adapter can identify
        # the target AP while a different USB adapter performs authorized capture.
        from ..core.wifi_connection import connected_networks
        if not self._wifi_lock.acquire(blocking=False):
            raise ServiceError('diagnostic_busy', 'Wi-Fi connection query is already running; retry shortly', 503)
        try:
            if include_available and sys.platform == 'linux':
                return self._linux_networks(refresh)
            result = connected_networks()
            self._wifi_snapshot = (result["observed_at"], result["items"])
            return result
        finally:
            self._wifi_lock.release()

    def network_observation(self, bssid):
        snapshot = self._wifi_snapshot
        if not snapshot:
            return None
        observed, items = snapshot
        names = {item["ssid"] for item in items if item.get("bssid") == bssid and item.get("ssid")
                 and item.get("ssid_encoding") != "hex" and item["ssid"].isprintable() and item["ssid"].strip()}
        if len(names) == 1:
            return {"bssid": bssid, "ssid": names.pop(), "observed_at": observed}

    def _linux_networks(self, refresh):
        from ..core.wifi_connection import linux_radios, networkmanager_networks
        radios = linux_radios(command)
        managed = any(r.get('mode') == 'managed' for r in radios.values())
        result = networkmanager_networks(command, refresh=refresh and managed)
        result['radios'] = radios
        monitor = any(r.get('mode') == 'monitor' for r in radios.values())
        if result['status'] == 'available':
            # Keep only the last successful list in this process, never a connection claim.
            self._wifi_snapshot = (result['observed_at'], [dict(row, connected=None) for row in result['items']])
        elif monitor or result['status'] == 'unavailable':
            if monitor and not managed:
                result['message'] = ('Để cập nhật danh sách, cần một card ở chế độ managed và NetworkManager đang chạy. '
                                     'Sau đó bấm Đọc mạng & thiết bị.')
            if self._wifi_snapshot:
                when, items = self._wifi_snapshot
                result.update(status='cached', source='Previous NetworkManager list',
                              cached_at=when, items=deepcopy(items))
        else:
            # An empty managed-mode refresh supersedes an earlier successful read.
            self._wifi_snapshot = None
        return result

    def tools(self):
        error = None
        try:
            tshark = find_tshark(self.config.tshark_path)
        except Exception as exc:
            tshark = None; error = str(exc)
        candidates = [tshark.with_name('dumpcap.exe' if os.name == 'nt' else 'dumpcap')] if tshark else []
        if os.name == 'nt': candidates.extend([Path(r'D:\Wireshark\dumpcap.exe'),Path(r'C:\Program Files\Wireshark\dumpcap.exe')])
        found = shutil.which('dumpcap')
        if found: candidates.append(Path(found))
        dumpcap = None
        for path in candidates:
            try:
                if path.is_file():
                    dumpcap = path.resolve()
                    break
            except OSError:
                # An unavailable optional volume must not abort discovery.
                continue
        helper = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32/Npcap/WlanHelper.exe'
        return {'tshark': str(tshark) if tshark else None, 'dumpcap': str(dumpcap) if dumpcap else None,
                'wlanhelper': str(helper) if os.name == 'nt' and helper.is_file() else None, 'error': error}

    def interfaces(self, refresh=False, cancel=None):
        with self._lock:
            check_cancel(cancel)
            if not refresh and self._cached is not None and time.monotonic() - self._at < 15:
                return deepcopy(self._cached)
            tools = self.tools()
            driver = npcap_state(cancel)
            evidence = command([tools['dumpcap'], '-D'], cancel=cancel) if tools.get('dumpcap') else {'ok': False, 'code': 'missing_dumpcap', 'output': ''}
            check_cancel(cancel)
            items = []
            for line in evidence.get('output', '').splitlines():
                match = re.fullmatch(r'(\d+)\.\s+(\S+?)(?:\s+\((.*)\))?', line.strip())
                if match:
                    # Use opaque stable IDs; capture uses the freshly enumerated name, never client args/paths.
                    import hashlib
                    name = match[2]
                    items.append({'id': hashlib.sha256(name.encode()).hexdigest()[:24], 'name': name,
                                  'description': match[3] or name, 'capture_verified': False})
                if len(items) >= 32: break
            self._generation += 1
            # Refresh must invalidate driver/mode evidence as well as the list.
            # Retired USB GUIDs cannot accumulate forever in this cache.
            self._capabilities.clear()
            self._cached = {'items': items, 'tools': tools, 'npcap': driver, 'evidence': evidence,
                            'generation': self._generation,
                            'capture_verified': False, 'read_only': True}
            self._at = time.monotonic()
            return deepcopy(self._cached)

    def capabilities(self, key, refresh=False, cancel=None):
        listing = self.interfaces(refresh, cancel)
        interface = next((x for x in listing['items'] if x['id'] == key), None)
        if interface is None:
            if not listing['evidence']['ok']:
                raise ServiceError('interface_list_failed', 'Không đọc được danh sách thiết bị từ Dumpcap. Kiểm tra quyền chạy Dumpcap rồi thử lại.', 503)
            raise ServiceError('interface_not_found',
                               'Thiết bị đã chọn không còn trong danh sách. Có thể thiết bị đã đổi tên hoặc bị ngắt kết nối. '
                               'Bấm “Đọc mạng & thiết bị” rồi chọn lại thiết bị thu.', 404)
        generation = listing['generation']
        with self._lock:
            cached = self._capabilities.get(key)
        if not refresh and cached and cached[0] == generation and time.monotonic() - cached[1] < 15:
            return deepcopy(cached[2])
        driver, tools = listing['npcap'], listing['tools']
        evidence = {}
        blockers = []
        if not tools.get('tshark'): blockers.append({'code': 'missing_tshark', 'message': 'TShark is not installed/found; AWID extraction is unavailable'})
        if not tools.get('dumpcap'): blockers.append({'code': 'missing_dumpcap', 'message': 'Dumpcap is not installed/found'})
        if os.name == 'nt':
            if driver.get('registry_present') is False and driver.get('dll_present') is False:
                blockers.append({'code': 'missing_npcap', 'message': 'Npcap registry/DLL installation is missing; driver installation requires a separate user-approved step'})
            if driver.get('dot11_support') is False:
                blockers.append({'code': 'npcap_dot11_disabled', 'message': 'Npcap Dot11Support=0: raw 802.11 support is disabled in this installation'})
            if driver.get('service_running') is False:
                blockers.append({'code': 'npcap_not_running', 'message': 'Npcap service is not running; application will not elevate/start it'})
        # AdminOnly can invoke NpcapHelper/UAC merely on opening an adapter. Do not auto-open it.
        import ctypes
        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin()) if os.name == 'nt' else None
        permission_block = os.name == 'nt' and driver.get('admin_only') and not is_admin
        if permission_block: blockers.append({'code': 'capture_permissions', 'message': 'Npcap AdminOnly requires a separately authorized capture privilege; no automatic elevation'})
        if tools.get('dumpcap') and not permission_block:
            evidence['link_types'] = command([tools['dumpcap'], '-i', interface['name'], '-L'], cancel=cancel,
                                             idle_seconds=12 if sys.platform == 'linux' else 5)
        links = re.findall(r'^\s+([A-Z][A-Z0-9_]+)\s+\(', evidence.get('link_types', {}).get('output', ''), re.M)
        monitor = 'unknown'
        current_mode = None
        current_channel = None
        guid = re.search(r'\{([0-9a-fA-F-]{36})\}', interface['name'])
        if tools.get('wlanhelper') and guid:
            for operation in ('modes', 'mode', 'channel'):
                evidence[operation] = command([tools['wlanhelper'], guid[1], operation], cancel=cancel)
                check_cancel(cancel)
            modes = evidence['modes']
            if modes['ok'] and modes['output'].strip():
                monitor = 'supported' if 'monitor' in re.split(r'[,\s]+', modes['output'].lower().strip()) else 'unsupported_reported'
                if monitor == 'unsupported_reported': blockers.append({'code': 'monitor_unsupported', 'message': 'WlanHelper currently reports no monitor operation mode; this is the current adapter/driver capability report'})
            if evidence['mode']['ok'] and evidence['mode']['output'].strip() in {'managed', 'monitor'}:
                current_mode = evidence['mode']['output'].strip()
            if evidence['channel']['ok'] and evidence['channel']['output'].strip().isdigit(): current_channel = int(evidence['channel']['output'].strip())
        if sys.platform == 'linux' and (iw := shutil.which('iw')):
            info = evidence['mode'] = command([iw, 'dev', interface['name'], 'info'], cancel=cancel)
            if info['ok']:
                mode = re.search(r'^\s*type\s+(\S+)', info['output'], re.M)
                channel = re.search(r'^\s*channel\s+(\d+)', info['output'], re.M)
                current_mode = mode[1] if mode else None
                current_channel = int(channel[1]) if channel else None
                phy = re.search(r'^\s*wiphy\s+(\d+)', info['output'], re.M)
                if phy:
                    modes = evidence['modes'] = command([iw, 'phy', 'phy' + phy[1], 'info'], cancel=cancel)
                    if modes['ok'] and re.search(r'^\s*\* monitor\s*$', modes['output'], re.M):
                        monitor = 'supported'
        raw = any(x in ('IEEE802_11', 'IEEE802_11_RADIO') for x in links)
        network_blockers = [b for b in blockers if b["code"] not in {"npcap_dot11_disabled", "monitor_unsupported"}]
        if current_mode == "monitor" or (links and all(x in ("IEEE802_11", "IEEE802_11_RADIO") for x in links)):
            network_blockers.append(dict(code="managed_required", message="Chọn thiết bị Managed hoặc Ethernet."))
        result = {**interface, 'tools': tools, 'network_blockers':network_blockers, 'npcap': driver, 'supported_link_types_current_mode': links,
                  'monitor_mode': monitor, 'current_mode': current_mode, 'current_channel': current_channel,
                  'raw_link_type_reported': raw, 'capture_verified': False, 'blockers': blockers,
                  'status': 'blocked' if blockers else 'requires_start_and_frame_verification', 'evidence': evidence,
                  'restoration_guid': guid[1] if guid else None,
                  'note': 'Ethernet in current mode is not proof of permanent hardware incompatibility. Raw 802.11 and network capture are verified independently from decoded frames.'}
        check_cancel(cancel)
        with self._lock:
            # A concurrent refresh/removal cannot repopulate retired evidence.
            if generation == self._generation:
                self._capabilities[key] = (generation, time.monotonic(), result)
        return deepcopy(result)

    def restore(self, evidence):
        helper = evidence['tools'].get('wlanhelper')
        guid = evidence.get('restoration_guid')
        prior = evidence.get('current_mode')
        if helper and guid and prior in {'managed', 'monitor'}:
            observed = command([helper, guid, 'mode'])
            if observed['ok'] and observed['output'].strip() == prior:
                return {'status': 'prior_mode_confirmed', 'mode': prior}
            restored = command([helper, guid, 'mode', prior])
            verified = command([helper, guid, 'mode'])
            return {'status': 'restored' if restored['ok'] and verified['ok'] and verified['output'].strip() == prior else 'manual_restore_required',
                    'prior_mode': prior, 'evidence': [observed, restored, verified]}
        return {'status': 'manual_verification_required', 'note': 'Previous mode could not be queried; verify adapter state after Stop. No mode was guessed.'}
