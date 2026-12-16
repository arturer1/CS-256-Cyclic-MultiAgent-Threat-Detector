import argparse
import json
from pathlib import Path
from tools.semantic_validation import check_dataset

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--dataset',default='data/architecture_v4/tasks.json');p.add_argument('--output',required=True)
    args=p.parse_args();out=Path(args.output)
    if out.exists():p.error('Semantic reports are immutable; choose a new output')
    report=check_dataset(args.dataset);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({k:report[k] for k in ('passed','checked_cases','families','source_subset_ceiling_percent')}))
    raise SystemExit(0 if report['passed'] else 1)
