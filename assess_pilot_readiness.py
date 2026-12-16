"""Assess a saved frozen development pilot locally without API/model calls."""
import argparse,json
from pathlib import Path
from dotenv import load_dotenv
from tools.study_results import read_study
from tools.development_readiness import assess


def main():
    load_dotenv();p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('plan');p.add_argument('--run-dir',required=True);p.add_argument('--output',required=True)
    a=p.parse_args();target=Path(a.output)
    if target.exists():raise ValueError('Readiness reports are immutable; choose a new output')
    plan,cases,rows,coverage=read_study(a.plan,a.run_dir)
    result=assess(plan,cases,rows,coverage);result['study_lock_sha256']=plan['lock_sha256']
    target.parent.mkdir(parents=True,exist_ok=True)
    with target.open('x',encoding='utf-8') as f:json.dump(result,f,indent=2)
    print(json.dumps({'report':str(target),'engineering_targets_met':result['engineering_targets_met'],'blockers':result['blockers'],'scientific_claim_authorized':False},indent=2))


if __name__=='__main__':main()
