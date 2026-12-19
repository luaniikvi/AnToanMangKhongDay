"""Read-only projections of measured fields. Never used for prediction."""
import base64
import json
import re
import zlib
from .awid_mapping import schema_document

# Optional columns. No change to required fields or their scalar conversion.
EXTRA = {
    'wlan.fc':'FT_UINT16', 'wlan.fc.tods':'FT_BOOLEAN', 'wlan.fc.fromds':'FT_BOOLEAN',
    'wlan.seq':'FT_UINT16', 'wlan.ssid':'FT_BYTES', 'wlan_radio.channel':'FT_UINT32',
    'wlan.rsn.akms.type':'FT_UINT8', 'wlan.rsn.pcs.type':'FT_UINT8',
    # Display-only RSSI. Not a model feature; the operator reads it in the frame table.
    'radiotap.dbm_antsignal':'FT_INT8',
    **{'wlan.'+k:'FT_ETHER' for k in ('sa','da','ta','ra','bssid')},
}
RSSI_FIELD = 'radiotap.dbm_antsignal'
RSSI_VALUE = re.compile(r'-?[0-9]{1,3}')


def rssi(text):
    """One dBm figure from a possibly multi-antenna radiotap value.

    radiotap repeats the field once per antenna, so TShark emits '-63,-63'.
    Report the strongest antenna rather than leaving the column blank.
    """
    if not isinstance(text, str):
        return None
    parts = [part for part in text.split(',') if RSSI_VALUE.fullmatch(part)]
    if not parts:
        return None
    return max(int(part) for part in parts)


FIELDS = ('frame.time_epoch','frame.len','frame.cap_len','wlan.fc.type','wlan.fc.subtype','wlan.fc','wlan.fc.ds',
          'wlan.fc.tods','wlan.fc.fromds','wlan.fc.retry','wlan.fc.protected','wlan.seq','wlan.frag',
          'wlan.sa','wlan.da','wlan.ta','wlan.ra','wlan.bssid','wlan.ssid','wlan.ds.current_channel',
          'wlan_radio.channel','radiotap.channel.freq','radiotap.dbm_antsignal','wlan.fixed.beacon',
          'wlan.fixed.capabilities.ess','wlan.fixed.capabilities.privacy','wlan.rsn.version',
          'wlan.rsn.gcs.type','wlan.rsn.pcs.type','wlan.rsn.akms.type',
          'wlan.rsn.capabilities.mfpc','wlan.rsn.capabilities.mfpr')
TYPES = {'0':'Management','1':'Control','2':'Data'}
MAC = re.compile(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}',re.I)


def project(fields, *, capture=True):
    result = {}
    if capture and fields.get('frame.number'):
        result['frame.number'] = fields['frame.number']
    for key in FIELDS:
        value = fields.get(key)
        if not isinstance(value,str) or value in ('','?') or len(value)>96:
            continue
        if key == 'wlan.ssid' and capture:
            if not re.fullmatch(r'(?:[a-fA-F0-9]{2}){1,32}',value):
                continue
            try:
                value = bytes.fromhex(value).decode('utf8')
            except UnicodeError:
                result['wlan.ssid.hex'] = value
                continue
        if not value.isprintable():
            continue
        if key in ('wlan.sa','wlan.da','wlan.ta','wlan.ra','wlan.bssid'):
            if not MAC.fullmatch(value):
                continue
            value = value.lower()
        if key == RSSI_FIELD:
            measured = rssi(value)
            if measured is None:
                continue
            value = str(measured)
        result[key] = value
    ds = result.get('wlan.fc.ds')
    if ds and re.fullmatch(r'(?:0x0*)?[0-3]',ds):
        result.setdefault('wlan.fc.tods',str(int(ds,16)&1))
        result.setdefault('wlan.fc.fromds',str(int(ds,16)>>1))
    kind = TYPES.get(result.get('wlan.fc.type'))
    if kind:
        result['type'] = kind
    return result


def csv_frames(frame, count):
    # Source fields only. The CSV line number is not the original frame number.
    columns = schema_document()['columns']
    positions = {}
    for field in FIELDS:
        source = field if field in columns else field.replace('wlan.', 'wlan_mgt.', 1)
        if source in columns:
            positions[field] = columns.index(source)
    return tuple(project(dict(zip(positions, row)),capture=False)
                 for row in frame.iloc[:count,list(positions.values())].itertuples(index=False,name=None))


def pack_frames(frames):
    """Only the allowlisted projection, never the original capture or payload."""
    return [base64.b64encode(zlib.compress(json.dumps(frame, ensure_ascii=False,
            separators=(",", ":")).encode(), 1)).decode("ascii") if frame else None for frame in frames]


def saved_frame(row):
    if "metadata" not in row.keys() or not row["metadata"]:
        return {}
    decoder = zlib.decompressobj()
    data = decoder.decompress(row["metadata"], 16384)
    return json.loads(data) if decoder.eof else {}


def network_fields(frame):
    """Only projected names and unicast BSSIDs. Probe requests carry a desired SSID."""
    bssid = frame.get('wlan.bssid')
    if not bssid or not MAC.fullmatch(bssid) or int(bssid[:2], 16) & 1 or bssid == '00:00:00:00:00:00':
        bssid = None
    subtype = frame.get('wlan.fc.subtype') if frame.get('wlan.fc.type') == '0' else None
    name = frame.get('wlan.ssid')
    if not name or not name.strip() or len(name.encode('utf-8')) > 32 or subtype == '4':
        name = None
    return bssid, name, bool(bssid and name and subtype in ('5', '8'))
