"""Foreign-network check: emits a diagnostic artifact, never rewrites subscriptions."""
import argparse, csv, json, pathlib
import connection_check as connection
from share import parse, split_subscription
from run_check import ident, measure

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--input',required=True);ap.add_argument('--xray',required=True)
    ap.add_argument('--output',required=True);ap.add_argument('--base-port',type=int,default=47000)
    a=ap.parse_args()
    parsed=[r for r in map(parse,split_subscription(pathlib.Path(a.input).read_text())) if r]
    recs=[r for r in parsed if connection.rejection(r) is None]
    results=measure(recs,connection.quick,a.xray,a.base_port,8,16)
    out=pathlib.Path(a.output);out.mkdir(parents=True,exist_ok=True)
    with (out/'advisory.csv').open('w',newline='') as f:
        w=csv.writer(f);w.writerow(['id','responding','config_error'])
        w.writerows((ident(r),results[r['base']]['ok'],results[r['base']].get('config_error',False)) for r in recs)
    summary={'input_records':len(parsed),'checked':len(recs),'not_tested_by_xray':len(parsed)-len(recs),
        'responding':sum(v['ok'] for v in results.values()),'keys_removed':0,'mode':'advisory'}
    (out/'summary.json').write_text(json.dumps(summary,indent=2));print(json.dumps(summary))

if __name__=='__main__':main()
