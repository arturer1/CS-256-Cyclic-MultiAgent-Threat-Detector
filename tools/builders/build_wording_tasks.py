import argparse
from tools.wording_dataset import build_dataset

if __name__=='__main__':
    p=argparse.ArgumentParser(description='Build an immutable wording-only successor offline.')
    p.add_argument('--source',default='data/architecture_v4/tasks.json')
    p.add_argument('--output',default='data/architecture_v5/tasks.json')
    a=p.parse_args();print(build_dataset(a.source,a.output))
