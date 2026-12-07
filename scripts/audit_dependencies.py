"""Read-only dependency inventory and opt-in public OSV advisory check.

Only public distribution names/versions are sent with --online. No project
source, captures, labels, model bytes or local paths leave the machine.
"""

import argparse
from datetime import datetime, timezone
from importlib import metadata
import json
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--online',action='store_true',help='Query published OSV advisories; no package install/update')
    parser.add_argument('--output',type=Path,default=ROOT/'work/phase7_dependency_audit.json')
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to(ROOT/'work'):
        parser.error('Audit output must stay inside project work/')
    packages = sorted([{'name':dist.metadata['Name'],'version':dist.version}
                       for dist in metadata.distributions() if dist.metadata.get('Name')],key=lambda x:x['name'].lower())
    result = {'timestamp_utc':datetime.now(timezone.utc).isoformat(timespec='seconds'),
              'scope':'Installed package metadata; no source/data/model transmission; no install/uninstall',
              'packages':packages, 'advisory_check':{'status':'not_requested'},
              'limitations':'Published advisory matching is not a penetration test or proof of absence of vulnerabilities.'}
    if args.online:
        payload = {'queries':[{'package':{'name':item['name'],'ecosystem':'PyPI'},'version':item['version']} for item in packages]}
        request = Request('https://api.osv.dev/v1/querybatch',data=json.dumps(payload).encode(),
                          headers={'Content-Type':'application/json','User-Agent':'WiFi-Sentinel-local-audit/0.7'})
        try:
            with urlopen(request,timeout=20) as response:
                raw = response.read(2*1024*1024+1)
            if len(raw)>2*1024*1024: raise ValueError('Response limit')
            answer = json.loads(raw)
            values = answer.get('results',[])
            if len(values)!=len(packages): raise ValueError('Incomplete response')
            findings = [{'package':package, 'advisories':value.get('vulns',[])}
                        for package,value in zip(packages,values) if value.get('vulns')]
            complete = not answer.get('next_page_token') and all(not value.get('next_page_token') for value in values)
            result['advisory_check'] = {'status':'complete' if complete else 'incomplete_pagination',
                'source':'https://api.osv.dev/v1/querybatch','queried_packages':len(packages),
                'findings':findings,'packages_with_published_matches':len(findings)}
        except Exception as exc:
            result['advisory_check'] = {'status':'unavailable','error_type':type(exc).__name__,
                                       'note':'No vulnerability result inferred from a failed/incomplete query'}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,indent=2),encoding='utf8')
    print(json.dumps({'output':str(output),'packages':len(packages),'advisory_check':result['advisory_check']},indent=2))


if __name__=='__main__':main()
