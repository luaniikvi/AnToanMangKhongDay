"""Passive inventory comparison on beacon/probe response evidence only."""
from hashlib import sha256
import json


def compare(profiles, ap, job):
    ssid, mac = ap.get('ssid'), ap['bssid']
    known = [p for p in profiles if p['bssid']==mac]
    managed = [p for p in profiles if ssid and p['ssid']==ssid]
    matched = [p for p in known if p['ssid']==ssid]
    reasons = []
    if managed and not matched:
        reasons.append(('BSSID', 'BSSID chưa được duyệt cho SSID quản lý', 'medium',
                        ', '.join(p['bssid'] for p in managed)))
    if known and ssid and not matched:
        reasons.append(('SSID', 'Tên mạng khác hồ sơ BSSID', 'medium',known[0]['ssid']))
    if matched:
        policy = matched[0]
        if policy['channels'] and ap.get('channel') and str(ap['channel']).isdigit():
            if int(ap['channel']) not in policy['channels']:
                reasons.append(('CHANNEL','Kênh khác danh sách cho phép','low',str(policy['channels'])))
        actual = dict(token.split('=',1) for token in ap['security'].split(' · ') if '=' in token)
        for token in policy['security'].split():
            field, expected = token.split('=')
            if field in actual and sorted(actual[field].split(',')) != sorted(expected.split(',')):
                reasons.append(('SECURITY_'+field, 'Khác cấu hình bảo mật công bố', 'high',token))
    for code, reason, priority, expected in reasons:
        evidence = {k:ap.get(k) for k in ('ssid','bssid','channel','frequency','security','source_row')}
        uid = sha256(json.dumps([job,code,evidence,expected],sort_keys=True).encode()).hexdigest()[:16]
        yield dict(id=uid,origin='Rule-based Detection',rule=code,reason=reason,severity=priority,
                   expected=expected,evidence=evidence,source_row=ap['source_row'],bssid=mac,
                   verification='Cần xác minh', recommendation='Kiểm tra danh mục AP, log controller và lịch đổi cấu hình. '
                   'Nhiều AP hợp lệ có thể cùng SSID. Chưa đủ bằng chứng kết luận Rogue AP hoặc Evil Twin.')
