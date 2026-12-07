"""Read the current Windows Wi-Fi association; never scan, connect or capture.

WlanQueryInterface(current_connection) is read-only. Windows may require location
consent for SSID/BSSID; report denial instead of elevating or guessing a network.
Native allocations and client handles are released on every path.
API contract: https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlanqueryinterface
"""

import ctypes as C
from datetime import datetime, timezone
from functools import lru_cache
import sys
from uuid import UUID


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


def connected_networks():
    result = {'items': [], 'errors': [], 'read_only': True, 'scan_performed': False,
              'capture_verified': False, 'source': 'Windows Native Wi-Fi current_connection',
              'observed_at': datetime.now(timezone.utc).isoformat(timespec='seconds')}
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
