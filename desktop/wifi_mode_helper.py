#!/usr/bin/python3 -IS
"""Standalone Polkit helper for a single, explicitly selected USB radio on Linux."""

import fcntl
import os
from pathlib import Path
import re
import subprocess
import sys


NET = Path('/sys/class/net')
TOOLS = {'iw': '/usr/sbin/iw', 'ip': '/usr/sbin/ip', 'nmcli': '/usr/bin/nmcli'}


def run(tool, *args):
    result = subprocess.run([TOOLS[tool], *args], stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, errors='replace', timeout=8,
                            env={'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin'})
    if result.returncode:
        raise RuntimeError(f'{tool} {result.stderr.strip()[:300]}')
    return result.stdout.strip()


def check_device(name, index, phy):
    dev = NET / name
    if (int((dev / 'ifindex').read_text()) != index or
            int((dev / 'phy80211/index').read_text()) != phy):
        raise RuntimeError('Thiết bị Wi-Fi đã thay đổi. Hãy đọc lại danh sách.')
    device = (dev / 'device').resolve(strict=True)
    if not any((p / 'idVendor').is_file() and (p / 'idProduct').is_file()
               for p in (device, *device.parents)):
        raise RuntimeError('Chỉ hỗ trợ chuyển chế độ cho USB Wi-Fi.')
    if any(p.name != name and (p / 'phy80211').resolve() == (dev / 'phy80211').resolve()
           for p in NET.iterdir()):
        raise RuntimeError('USB đang dùng chung với một giao diện khác.')


def state(name):
    info = run('iw', 'dev', name, 'info')
    mode = re.search(r'^\s*type\s+(\S+)', info, re.M)
    freq = re.search(r'^\s*channel\s+\d+\s+\((\d+)(?:\.0+)? MHz\)', info, re.M)
    if not mode or mode[1] not in ('managed', 'monitor'):
        raise RuntimeError('Không xác định được chế độ Managed hoặc Monitor.')
    return mode[1], int(freq[1]) if freq else 0


def change(name, index, phy, target, frequency):
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', name):
        raise ValueError('Tên thiết bị Wi-Fi không hợp lệ.')
    if target not in ('managed', 'monitor') or (frequency and
            (target != 'monitor' or not 2300 <= frequency <= 7125)):
        raise ValueError('Chế độ hoặc tần số không hợp lệ.')

    def check():
        check_device(name, index, phy)

    check()
    original, old_freq = state(name)
    if original == target:
        raise RuntimeError('Chế độ đã thay đổi. Hãy đọc lại thiết bị.')
    if target == 'monitor':
        capabilities = run('iw', 'phy', f'phy{phy}', 'info')
        if not re.search(r'^\s*\* monitor\s*$', capabilities, re.M):
            raise RuntimeError('Driver của USB không báo hỗ trợ Monitor.')
        if frequency:
            channel = re.search(rf'^\s*\* {frequency}(?:\.0+)? MHz \[\d+\](.*)$', capabilities, re.M)
            if not channel or 'disabled' in channel[1]:
                raise RuntimeError('USB không hỗ trợ tần số của Wi-Fi đã chọn hoặc kênh bị vô hiệu hóa.')
        if run('iw', 'dev', name, 'link') != 'Not connected.':
            raise RuntimeError('USB đang kết nối Wi-Fi. Ngắt kết nối trên USB trước khi chuyển sang Monitor.')

    up = bool(int((NET / name / 'flags').read_text(), 0) & 1)
    try:
        nm_running = run('nmcli', '-t', '-f', 'RUNNING', 'general') == 'running'
    except (FileNotFoundError, RuntimeError):
        nm_running = False
    nm_owned = (nm_running and original == 'managed' and
                run('nmcli', '-g', 'GENERAL.NM-MANAGED', 'device', 'show', name) == 'yes')

    def manage(enabled):
        check()
        run('nmcli', 'device', 'set', name, 'managed', 'yes' if enabled else 'no')

    def apply(mode, mhz, bring_up):
        check()
        run('ip', 'link', 'set', 'dev', name, 'down')
        check()
        run('iw', 'dev', name, 'set', 'type', mode)
        if bring_up:
            check()
            run('ip', 'link', 'set', 'dev', name, 'up')
            if mode == 'monitor' and mhz:
                check()
                run('iw', 'dev', name, 'set', 'freq', str(mhz))
        check()
        actual, tuned = state(name)
        if actual != mode or (bring_up and mode == 'monitor' and mhz and tuned != mhz):
            raise RuntimeError('Không xác minh được chế độ hoặc tần số sau khi chuyển.')

    started = False
    try:
        if nm_owned:
            manage(False)
        started = True
        apply(target, frequency, True)
        if target == 'managed' and nm_running:
            manage(True)
    except Exception as error:
        try:
            try:
                if started:
                    apply(original, old_freq, up)
            finally:
                if nm_owned:
                    manage(True)
        except Exception as restore_error:
            raise RuntimeError(f'{error}. Cần kiểm tra lại USB vì khôi phục thất bại. {restore_error}') from error
        raise RuntimeError(f'{error}. Đã khôi phục chế độ cũ.') from error


if __name__ == '__main__':
    if os.geteuid() != 0 or len(sys.argv) != 6:
        sys.exit('Cần xác thực hệ thống để đổi chế độ USB Wi-Fi.')
    try:
        with open('/run/wifi-sentinel-mode.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _, interface, ifindex, wiphy, mode, mhz = sys.argv
            change(interface, int(ifindex), int(wiphy), mode, int(mhz))
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
