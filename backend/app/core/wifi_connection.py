"""Read Windows associations or the system Wi-Fi list on Linux.

WlanQueryInterface(current_connection) is read-only. Windows may require location
consent for SSID/BSSID; report denial instead of elevating or guessing a network.
Native allocations and client handles are released on every path.
API contract: https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlanqueryinterface
"""

import csv
import ctypes as C
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
import re
import sys
from uuid import UUID

from .wireless import unicast


DWORD = C.c_uint32
MAX_INTERFACES = 32


class GUID(C.Structure):
    _fields_ = [('data1', DWORD), ('data2', C.c_uint16), ('data3', C.c_uint16), ('data4', C.c_ubyte * 8)]


class InterfaceInfo(C.Structure):
    _fields_ = [('guid', GUID), ('description', C.c_wchar * 256), ('state', DWORD)]


class SSID(C.Structure):
    _fields_ = [('length', DWORD), ('data', C.c_ubyte * 32)]


class Association(C.Structure):
    _fields_ = [('ssid', SSID), ('bss_type', DWORD), ('bssid', C.c_ubyte * 6),
                ('phy_type', DWORD), ('phy_index', DWORD), ('signal', DWORD),
                ('rx_rate', DWORD), ('tx_rate', DWORD)]


class Connection(C.Structure):
    _fields_ = [('state', DWORD), ('mode', DWORD), ('profile', C.c_wchar * 256),
                ('association', Association), ('security', DWORD * 4)]


class WifiReadError(Exception):
    def __init__(self, code, operation):
        self.code, self.operation = code, operation
        super().__init__(f'{operation}: Windows error {code}')


@lru_cache(maxsize=1)
def _windows_api():
    api = C.WinDLL('wlanapi.dll', winmode=0x800)  # System32 only
    signatures = {
        'WlanOpenHandle': [DWORD, C.c_void_p, C.POINTER(DWORD), C.POINTER(C.c_void_p)],
        'WlanEnumInterfaces': [C.c_void_p, C.c_void_p, C.POINTER(C.c_void_p)],
        'WlanQueryInterface': [C.c_void_p, C.POINTER(GUID), DWORD, C.c_void_p,
                               C.POINTER(DWORD), C.POINTER(C.c_void_p), C.POINTER(DWORD)],
        'WlanCloseHandle': [C.c_void_p, C.c_void_p],
    }
    for name, args in signatures.items():
        function = getattr(api, name)
        function.argtypes, function.restype = args, DWORD
    api.WlanFreeMemory.argtypes, api.WlanFreeMemory.restype = [C.c_void_p], None
    return api


def _query_windows(api):
    handle, listing, version = C.c_void_p(), C.c_void_p(), DWORD()
    items, errors = [], []
    try:
        code = api.WlanOpenHandle(2, None, C.byref(version), C.byref(handle))
        if code: raise WifiReadError(code, 'WlanOpenHandle')
        code = api.WlanEnumInterfaces(handle, None, C.byref(listing))
        if code: raise WifiReadError(code, 'WlanEnumInterfaces')
        if not listing.value: raise ValueError('Empty interface pointer')
        count = C.cast(listing, C.POINTER(DWORD))[0]
        if count > MAX_INTERFACES: raise ValueError('Wi-Fi interface count exceeds limit')
        entries = (InterfaceInfo * count).from_address(listing.value + 2 * C.sizeof(DWORD))
        for entry in entries:
            if entry.state != 1: continue  # wlan_interface_state_connected
            guid = str(UUID(bytes_le=bytes(entry.guid)))
            data, size, value_type = C.c_void_p(), DWORD(), DWORD()
            try:
                code = api.WlanQueryInterface(handle, C.byref(entry.guid), 7, None,
                                               C.byref(size), C.byref(data), C.byref(value_type))
                if code:
                    errors.append({'interface_guid': guid, 'windows_error': code})
                    continue
                if not data.value or size.value < C.sizeof(Connection):
                    raise ValueError('Incomplete current-connection structure')
                connection = C.cast(data, C.POINTER(Connection)).contents
                association = connection.association
                if connection.state != 1: continue  # association changed during query
                mac = bytes(association.bssid)
                if association.bss_type != 1 or not 0 < association.ssid.length <= 32 or not any(mac) or mac[0] & 1:
                    errors.append({'interface_guid': guid, 'code': 'invalid_association'})
                    continue
                raw_ssid = bytes(association.ssid.data)[:association.ssid.length]
                try:
                    ssid, encoding = raw_ssid.decode('utf-8'), 'utf-8'
                except UnicodeDecodeError:
                    ssid, encoding = raw_ssid.hex(), 'hex'  # preserve bytes; no invented SSID
                items.append({'interface_guid': guid, 'interface_description': entry.description,
                              'ssid': ssid, 'ssid_encoding': encoding,
                              'bssid': ':'.join(f'{part:02x}' for part in mac)})
            finally:
                if data.value: api.WlanFreeMemory(data)
    finally:
        if listing.value: api.WlanFreeMemory(listing)
        if handle.value: api.WlanCloseHandle(handle, None)
    return items, errors


def _result(source):
    return {'items': [], 'errors': [], 'read_only': True, 'scan_performed': False,
            'capture_verified': False, 'source': source,
            'observed_at': datetime.now(timezone.utc).isoformat(timespec='seconds')}


def linux_radios(run):
    """Identify a radio across interface renames from the local iw inventory."""
    info = run(['iw', 'dev'])
    if not info['ok']:
        return {}
    radios = {}
    phy = radio = None
    for line in info['output'].splitlines():
        line = line.strip()
        if match := re.fullmatch(r'phy#(\d+)', line):
            phy, radio = int(match[1]), None
        elif line == 'Unnamed/non-netdev interface':
            radio = None
        elif match := re.fullmatch(r'Interface (.+)', line):
            radio = radios[match[1]] = {'phy': phy}
        elif radio is not None:
            if match := re.fullmatch(r'ifindex (\d+)', line):
                radio['ifindex'] = int(match[1])
            elif line.startswith('type '):
                radio['mode'] = line[5:]
            elif match := re.match(r'channel (\d+) \((\d+)(?:\.0+)? MHz\)', line):
                radio.update(channel=int(match[1]), frequency_mhz=int(match[2]))
    for name, radio in radios.items():
        device = (Path('/sys/class/net') / name / 'device').resolve()
        radio['usb'] = any((p / 'idVendor').is_file() and (p / 'idProduct').is_file()
                           for p in (device, *device.parents))
    return radios


def networkmanager_networks(run, *, refresh=False):
    """Read the same AP list as the system Wi-Fi menu, including disconnected radios."""
    # Hex avoids ambiguous separators, control characters and locale conversions in SSIDs.
    args = ['nmcli', '--terse', '--colors', 'no', '--escape', 'yes',
            '--fields', 'DEVICE,IN-USE,SSID-HEX,BSSID,CHAN,FREQ',
            'device', 'wifi', 'list', '--rescan']
    response = run([*args, 'yes' if refresh else 'no'], limit=256 * 1024, idle_seconds=12 if refresh else 5)
    fallback = refresh and not response['ok']
    if fallback:
        response = run([*args, 'no'], limit=256 * 1024)
    result = _result('NetworkManager' if refresh and not fallback else 'NetworkManager cache')
    if refresh:
        # nmcli can return cached entries even after a refresh request.
        result.update(read_only=False, scan_requested=True, scan_performed=None)
    if not response['ok']:
        message = 'Không đọc được danh sách Wi-Fi. Kiểm tra NetworkManager và nmcli.'
        if 'NetworkManager is not running' in response.get('error', ''):
            message = 'NetworkManager đã dừng nên không thể cập nhật danh sách Wi-Fi.'
        return {**result, 'status': 'unavailable', 'errors': [{'code': response['code']}], 'message': message}
    seen = set()
    rows = csv.reader(response['output'].splitlines(), delimiter=':', escapechar='\\', quoting=csv.QUOTE_NONE)
    for row in rows:
        try:
            device, active, ssid_hex, mac, channel, freq = row
            mac = mac.lower()
            raw = bytes.fromhex(ssid_hex) if ssid_hex != '--' else b''
            mhz = int(freq.split(' ', 1)[0])
            channel = int(channel)
            if not device or not unicast(mac) or len(raw) > 32 or channel < 1 or mhz <= 0:
                raise ValueError
        except ValueError:
            result['errors'].append({'code': 'invalid_wifi_entry'})
            continue
        if (device, mac) in seen:
            continue
        seen.add((device, mac))
        try:
            ssid = raw.decode('utf-8')
            if not ssid.isprintable():
                raise ValueError
            encoding = 'utf-8'
        except ValueError:
            ssid, encoding = raw.hex(), 'hex'
        band = None
        if 2400 <= mhz < 2500:
            band = '2,4 GHz'
        elif 4900 <= mhz < 5925:
            band = '5 GHz'
        elif 5925 <= mhz <= 7125:
            band = '6 GHz'
        result['items'].append({'interface_description': device, 'connected': active == '*',
                                'bssid': mac, 'ssid': ssid, 'ssid_encoding': encoding,
                                'channel': channel, 'frequency_mhz': mhz, 'band': band})
    if result['items']:
        message = f"NetworkManager ghi nhận {len(result['items'])} điểm phát."
        if fallback:
            message += ' Không thể làm mới nên đang hiển thị danh sách có sẵn của hệ thống.'
        return {**result, 'status': 'available', 'message': message}
    if result['errors']:
        return {**result, 'status': 'unavailable',
                'message': 'Không đọc được định dạng danh sách Wi-Fi từ nmcli.'}
    return {**result, 'status': 'empty',
            'message': 'NetworkManager chưa thấy điểm phát. Kiểm tra Wi-Fi đã bật và card ở chế độ managed, rồi đọc lại.'}


def connected_networks():
    result = _result('Windows Native Wi-Fi current_connection')
    if sys.platform != 'win32':
        return {**result, 'status': 'unsupported_platform',
                'message': 'Tự đọc Wi-Fi đang kết nối hiện hỗ trợ Windows. Bạn có thể nhập BSSID thủ công.'}
    try:
        result['items'], result['errors'] = _query_windows(_windows_api())
    except WifiReadError as error:
        result['errors'] = [{'windows_error': error.code, 'operation': error.operation}]
    except (OSError, ValueError, AttributeError):
        return {**result, 'status': 'unavailable',
                'message': 'Chưa đọc được kết nối Wi-Fi từ Windows. Thử lại hoặc nhập BSSID thủ công.'}
    if result['items']:
        return {**result, 'status': 'available', 'message': 'Đã đọc Wi-Fi đang kết nối; chưa bắt đầu giám sát.'}
    if any(x.get('windows_error') == 5 for x in result['errors']):
        return {**result, 'status': 'permission_denied',
                'message': 'Windows từ chối quyền đọc tên Wi-Fi/BSSID. Có thể liên quan quyền Vị trí (Privacy & security > Location). Ứng dụng không tự đổi quyền; bạn có thể nhập BSSID thủ công.'}
    if result['errors']:
        return {**result, 'status': 'unavailable',
                'message': 'Windows chưa cung cấp thông tin kết nối Wi-Fi. Kiểm tra kết nối và dịch vụ WLAN, rồi thử lại; có thể nhập BSSID thủ công.'}
    return {**result, 'status': 'disconnected',
            'message': 'Máy chưa kết nối Wi-Fi. Kết nối mạng muốn giám sát rồi bấm Đọc lại Wi-Fi, hoặc nhập BSSID thủ công cho mạng được cấp phép.'}
