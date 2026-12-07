"""Controlled Native-Wi-Fi/API contracts, not physical capture/attack evidence."""

import ctypes as C
from concurrent.futures import ThreadPoolExecutor
import threading
from uuid import UUID

from fastapi.testclient import TestClient
import pytest

from backend.app.core import wifi_connection as wifi
from backend.app.core.inference import artifact_checksums
from backend.app.main import create_app
from backend.app.server_config import ServerConfig


class NativeContract:
    """Own Python allocations resembling the documented Windows ABI only."""
    def __init__(self, *, count=1, state=1, error=0, ssid='CONTRACT Wi-Fi Việt',
                 mac=b'\x02\x11\x22\x33\x44\x55', size=None, enum_error=0, open_error=0):
        self.count, self.error, self.size = count, error, size
        self.enum_error, self.open_error = enum_error, open_error
        self.closed, self.freed, self.calls = 0, [], []
        self.listing = C.create_string_buffer(8 + C.sizeof(wifi.InterfaceInfo) * count)
        C.cast(self.listing, C.POINTER(wifi.DWORD))[0] = count
        entries = (wifi.InterfaceInfo * count).from_buffer(self.listing, 8)
        for index, entry in enumerate(entries):
            entry.guid = wifi.GUID.from_buffer_copy(UUID(int=index+1).bytes_le)
            entry.description, entry.state = f'CONTRACT adapter {index}', state
        self.connection = wifi.Connection()
        self.connection.state = 1
        association = self.connection.association
        raw = ssid.encode('utf-8') if isinstance(ssid, str) else ssid
        association.ssid.length, association.bss_type = len(raw), 1
        association.ssid.data[:] = raw[:32].ljust(32, b'\0')
        association.bssid[:] = mac

    def WlanOpenHandle(self, version, reserved, actual, handle):
        self.calls.append('open')
        assert version == 2 and reserved is None
        if not self.open_error: handle._obj.value = 42
        return self.open_error

    def WlanEnumInterfaces(self, handle, reserved, listing):
        self.calls.append('enum')
        if not self.enum_error: listing._obj.value = C.addressof(self.listing)
        return self.enum_error

    def WlanQueryInterface(self, handle, guid, opcode, reserved, size, data, kind):
        self.calls.append('query')
        assert opcode == 7 and reserved is None  # no scan/set/capture operation
        data._obj.value = C.addressof(self.connection)
        size._obj.value = C.sizeof(wifi.Connection) if self.size is None else self.size
        return self.error

    def WlanFreeMemory(self, pointer): self.freed.append(pointer.value)
    def WlanCloseHandle(self, handle, reserved): self.closed += 1; return 0


def test_documented_windows_abi_layout():
    if C.sizeof(C.c_wchar) != 2: pytest.skip('Windows WCHAR ABI only')
    assert C.sizeof(wifi.GUID) == 16
    assert C.sizeof(wifi.InterfaceInfo) == 532
    assert C.sizeof(wifi.Association) == 68
    assert C.sizeof(wifi.Connection) == 604


def test_read_unicode_current_connection_and_release_native_memory():
    api = NativeContract()
    items, errors = wifi._query_windows(api)
    assert not errors and len(items) == 1
    assert items[0]['ssid'] == 'CONTRACT Wi-Fi Việt'
    assert items[0]['bssid'] == '02:11:22:33:44:55'
    assert items[0]['interface_guid'] == str(UUID(int=1))
    assert api.closed == 1 and len(api.freed) == 2
    assert api.calls == ['open', 'enum', 'query']


def test_multiple_adapters_keep_distinct_identity():
    api = NativeContract(count=2)
    items, errors = wifi._query_windows(api)
    assert len(items) == 2 and not errors
    assert items[0]['interface_guid'] != items[1]['interface_guid']
    assert api.closed == 1 and len(api.freed) == 3


def test_unassociated_adapter_is_not_a_target():
    api = NativeContract(state=4)
    assert wifi._query_windows(api) == ([], [])
    assert 'query' not in api.calls and api.closed == 1 and len(api.freed) == 1


@pytest.mark.parametrize('change', ['empty_ssid', 'long_ssid', 'zero_mac', 'multicast_mac', 'adhoc'])
def test_invalid_association_is_not_invented(change):
    api = NativeContract()
    association = api.connection.association
    if change == 'empty_ssid': association.ssid.length = 0
    if change == 'long_ssid': association.ssid.length = 33
    if change == 'zero_mac': association.bssid[:] = b'\0' * 6
    if change == 'multicast_mac': association.bssid[0] = 1
    if change == 'adhoc': association.bss_type = 2
    items, errors = wifi._query_windows(api)
    assert not items and errors[0]['code'] == 'invalid_association'
    assert api.closed == 1 and len(api.freed) == 2


def test_non_utf8_ssid_is_preserved_as_bytes():
    items, _ = wifi._query_windows(NativeContract(ssid=b'\xff\xfe'))
    assert items[0]['ssid'] == 'fffe' and items[0]['ssid_encoding'] == 'hex'


@pytest.mark.parametrize('count,size,enum_error,open_error', [(33, None, 0, 0), (1, 4, 0, 0), (1, None, 1062, 0), (1, None, 0, 1062)])
def test_native_error_paths_close_only_owned_resources(count, size, enum_error, open_error):
    api = NativeContract(count=count, size=size, enum_error=enum_error, open_error=open_error)
    with pytest.raises((ValueError, wifi.WifiReadError)):
        wifi._query_windows(api)
    assert api.closed == (0 if open_error else 1)
    assert len(api.freed) == (0 if enum_error or open_error else 2 if size else 1)


@pytest.mark.parametrize('error,status', [(5, 'permission_denied'), (1062, 'unavailable'), (5023, 'unavailable')])
def test_windows_denial_or_race_is_explicit_and_read_only(monkeypatch, error, status):
    api = NativeContract(error=error)
    monkeypatch.setattr(wifi.sys, 'platform', 'win32')
    monkeypatch.setattr(wifi, '_windows_api', lambda: api)
    result = wifi.connected_networks()
    assert result['status'] == status and not result['items']
    assert result['read_only'] and not result['scan_performed'] and not result['capture_verified']
    assert result['errors'][0]['windows_error'] == error
    assert api.closed == 1 and len(api.freed) == 2


def test_non_windows_keeps_manual_fallback(monkeypatch):
    monkeypatch.setattr(wifi.sys, 'platform', 'linux')
    monkeypatch.setattr(wifi, '_windows_api', lambda: pytest.fail('Windows API must not run'))
    assert wifi.connected_networks()['status'] == 'unsupported_platform'


@pytest.fixture(scope='module')
def client(tmp_path_factory):
    app = create_app(ServerConfig(runtime_dir=tmp_path_factory.mktemp('wifi-connection')))
    before = artifact_checksums()
    with TestClient(app, base_url='http://127.0.0.1:8000') as current:
        yield current
    assert artifact_checksums() == before
    assert not app.state.runtime.db._thread.is_alive()


def test_local_api_uses_reader_without_capture_or_database_jobs(client, monkeypatch):
    api = NativeContract()
    monkeypatch.setattr(wifi, '_windows_api', lambda: api)
    monkeypatch.setattr(wifi.sys, 'platform', 'win32')
    response = client.get('/api/wifi/connection')
    assert response.status_code == 200 and response.json()['status'] == 'available'
    assert response.json()['items'][0]['bssid'] == '02:11:22:33:44:55'
    assert response.headers['cache-control'] == 'no-store'
    assert client.get('/api/capture/status').json()['active'] is False
    assert client.get('/api/history').json()['total'] == 0
    assert client.get('/api/wifi/connection', headers={'Origin': 'https://untrusted.example'}).status_code == 403
    assert client.post('/api/wifi/connection').status_code == 405


def test_reader_offloads_and_bounds_concurrency(client, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    def held():
        entered.set()
        assert release.wait(5)
        return {'items': [], 'status': 'disconnected', 'read_only': True}
    monkeypatch.setattr(wifi, 'connected_networks', held)
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(client.get, '/api/wifi/connection')
        try:
            assert entered.wait(3)
            assert client.get('/api/health').status_code == 200
            response = client.get('/api/wifi/connection')
            assert response.status_code == 503 and response.json()['error']['code'] == 'diagnostic_busy'
        finally:
            release.set()
        assert future.result(timeout=5).status_code == 200
    assert not client.app.state.runtime.streaming.diagnostics._wifi_lock.locked()
