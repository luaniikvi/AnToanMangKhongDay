"""Create tiny, explicitly labeled CONTRACT files for a software demonstration.

Constructed bytes are never transmitted, captured or evidence of an attack.
No production database, model, real dataset or existing file is changed.
"""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT=Path(__file__).resolve().parents[1]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--contract',action='store_true',help='Required acknowledgment: software fixtures, no efficacy benchmark')
    args=parser.parse_args()
    if not args.contract: parser.error('--contract is required')
    sys.path.insert(0,str(ROOT/'tests'))
    from capture_fixtures import wifi_frames, pcap_bytes, pcapng_bytes
    target=ROOT/'work'/'demo-contract'
    target.mkdir(parents=True,exist_ok=True)
    frames=wifi_frames()*60
    timed=bytearray(pcap_bytes(frames))
    position=24
    for index,frame in enumerate(frames):
        struct.pack_into('<II',timed,position,1_700_000_000+index//20,(index%20)*50000)
        position+=16+len(frame)
    files={'CONTRACT-Replay.pcap':bytes(timed),'CONTRACT-WiFi.pcapng':pcapng_bytes(frames),
           'CONTRACT-Ethernet-rejected.pcap':pcap_bytes([bytes(60)],link=1),
           'CONTRACT-invalid.csv':b'wrong,columns\n',
           'CONTRACT-missing.csv':((','.join(['?']*154)+'\n')*5).encode(),
           'CONTRACT-AWID-shape.csv':((','.join(str(i%2) for i in range(154))+'\n')*120).encode()}
    manifest={'scope':'CONTRACT SOFTWARE DEMO ONLY. Constructed bytes, not observed Wi-Fi, labels, attacks or independent evaluation.',
              'network_capture_performed':False,'files':[]}
    for name,body in files.items():
        path=target/name
        if path.exists():
            if path.read_bytes()!=body: raise SystemExit(f'Refusing to overwrite changed file: {path}')
        else:
            with path.open('xb') as destination: destination.write(body)
        manifest['files'].append({'name':name,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()})
    encoded=json.dumps(manifest,ensure_ascii=False,indent=2)+'\n'
    info=target/'CONTRACT-MANIFEST.json'
    if not info.exists():
        with info.open('x',encoding='utf8') as destination: destination.write(encoded)
    elif info.read_text(encoding='utf8')!=encoded:
        raise SystemExit('Refusing to overwrite changed CONTRACT manifest')
    print(encoded)


if __name__=='__main__':main()
