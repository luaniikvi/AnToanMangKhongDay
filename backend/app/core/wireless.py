"""Passive summaries of retained observations. No inference, action or payload."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import math
from .frame_view import MAC, saved_frame

# Keep optional review code dormant in the AI-focused desktop and local API.
ENABLE_AP_REVIEW = False


def number(value):
    try:
        v = float(value)
        return v if math.isfinite(v) else None
    except (ValueError, TypeError):
        return None


def timestamp(value):
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec='milliseconds')
    except (ValueError, OverflowError, OSError, TypeError):
        return None


def security(frame):
    """Only explicit advertisements, no inference from silence or Protected."""
    parts = []
    for field, label in [('wlan.fixed.capabilities.privacy','Privacy'),('wlan.rsn.version','RSN'),
                         ('wlan.rsn.akms.type','AKM'),('wlan.rsn.pcs.type','Pairwise'),
                         ('wlan.rsn.gcs.type','Group'),('wlan.rsn.capabilities.mfpc','MFPC'),
                         ('wlan.rsn.capabilities.mfpr','MFPR')]:
        value = frame.get(field)
        if value is not None:
            parts.append(label+'='+{'True':'1','False':'0'}.get(value,value))
    return ' · '.join(parts)


def unicast(mac):
    return bool(mac and MAC.fullmatch(mac) and not int(mac[:2],16)&1 and mac != '00:00:00:00:00:00')


def observe(bucket, key, t, abnormal, **identity):
    item = bucket.setdefault(key, dict(identity, count=0, abnormal=0, first=None, last=None))
    item['count'] += 1
    item['abnormal'] += int(abnormal)
    if t:
        item['first'] = min(t,item['first'] or t)
        item['last'] = max(t,item['last'] or t)
    return item


def overview(cache, job, records, alert_times, profiles, query='', kind=None, offset=0, section='frames'):
    if profiles:
        from .ap_rules import compare
    aps, devices, flags, bss = {}, {}, {}, {}
    kinds, channels, labels = Counter(), Counter(), Counter()
    rates, signals = Counter(), defaultdict(list)
    frames = []
    matched = observed = 0
    query = query.casefold()
    for record in records:
        source = record['source_row']
        f = cache.get(job, source)[1] or saved_frame(record)
        if not f:
            continue
        observed += 1
        predicted = record['predicted_label']
        if predicted:
            labels[predicted] += 1
        abnormal = bool(predicted and predicted!='normal')
        category = f.get('type')
        if category:
            kinds[category] += 1
        channel = f.get('wlan.ds.current_channel') or f.get('wlan_radio.channel')
        if channel:
            channels[channel] += 1
        epoch = number(f.get('frame.time_epoch'))
        t = timestamp(epoch)
        signal = number(f.get('radiotap.dbm_antsignal'))
        if t:
            second = t[:19]+'Z'
            rates[second] += 1
            if signal is not None:
                signals[second].append(signal)
        for address in {f.get('wlan.'+field) for field in ('sa','da','ta','ra')}:
            if unicast(address):
                observe(devices,address,t,abnormal,mac=address)
        bssid = f.get('wlan.bssid')
        ssid = f.get('wlan.ssid')
        if unicast(bssid):
            observe(bss,bssid,t,abnormal)
        if (category=='Management' and f.get('wlan.fc.subtype') in ('5','8')
                and f.get('wlan.fixed.capabilities.ess') in ('1','True') and unicast(bssid)):
            sec = security(f)
            freq = f.get('radiotap.channel.freq')
            key = (bssid,ssid,channel,freq,sec)
            ap = observe(aps,key,t,abnormal,bssid=bssid,ssid=ssid,channel=channel,frequency=freq,
                         security=sec,source_row=source,rssi=signal)
            if signal is not None:
                ap['rssi'] = signal
            if profiles and ap['count']==1:
                for flag in compare(profiles,ap,job):
                    flags[flag['id']] = (flag,ap)
        if kind and category!=kind:
            continue
        if query and query not in (str(source)+' '+str(predicted or '')+' '+' '.join(
                f'{k}={v}' for k,v in f.items())).casefold():
            continue
        if offset<=matched<offset+100:
            frames.append(dict(id=record['id'],source_row=source,category_name=category,
                               subtype=f.get('wlan.fc.subtype'),ssid=ssid,bssid=bssid,channel=channel,
                               rssi=signal,predicted_label=predicted,source=f.get('wlan.sa'),time=t))
        matched += 1
    buckets = {'aps':aps,'devices':devices,'rules':flags}
    items, total = frames, matched
    if section in buckets:
        values = buckets[section]
        total = len(values)
        from itertools import islice
        items = list(islice(values.values(),offset,offset+100))
        if section=='aps':
            items = [dict(ap,bss_count=bss[ap['bssid']]['count'],
                          bss_abnormal=bss[ap['bssid']]['abnormal']) for ap in items]
        if section=='rules':
            items = [dict(flag,count=ap['count'],first=ap['first'],last=ap['last']) for flag,ap in items]
    charts = {'types':dict(kinds),'channels':dict(channels.most_common(100)),'labels':dict(labels),
              'frames':dict(sorted(rates.items())[-120:]),
              'rssi':{k:sum(signals[k])/len(signals[k]) for k in sorted(signals)[-120:]},
              'alerts':dict(sorted(Counter(t[:19]+'Z' for t in alert_times).items())[-120:])}
    result = dict(items=items,total=total,observed=observed,charts=charts,ap_count=len(aps),
                  device_count=len(devices),section=section,offset=offset)
    if ENABLE_AP_REVIEW:
        result['flag_count'] = len(flags)
    return result
