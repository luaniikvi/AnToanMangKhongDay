"""Read-only capture diagnostics. Never starts capture, changes mode or installs a driver."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from backend.app.server_config import ServerConfig
from backend.app.services.capture_diagnostics import CaptureDiagnostics, command


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--interface-description',help='Exact description from the interface list, e.g. Wi-Fi 2')
    parser.add_argument('--output',type=Path,default=ROOT/'work/phase5_hardware.json')
    args=parser.parse_args()
    diagnostics=CaptureDiagnostics(ServerConfig())
    inventory=diagnostics.interfaces(refresh=True)
    selected=None
    if args.interface_description:
        selected=next((x for x in inventory['items'] if x['description']==args.interface_description),None)
        if selected is None: parser.error('Interface description was not found; enumerate first')
    result={'timestamp_utc':datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'scope':'Read-only hardware/tools/driver evidence; NO capture, adapter change, elevation or installation',
            'inventory':inventory,'selected_capabilities':diagnostics.capabilities(selected['id'],refresh=True) if selected else None,
            'capture_performed':False,'frame_80211_observed':False}
    import os
    if os.name=='nt':result['driver_evidence']=command([Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/netsh.exe','wlan','show','drivers'])
    output=args.output.resolve()
    if not output.is_relative_to(ROOT/'work'):parser.error('Diagnostic output must stay in project work/')
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf8')
    print(json.dumps({'output':str(output),'interfaces':len(inventory['items']),
          'blockers':result['selected_capabilities']['blockers'] if selected else [],'capture_performed':False},ensure_ascii=False,indent=2))


if __name__=='__main__':main()
