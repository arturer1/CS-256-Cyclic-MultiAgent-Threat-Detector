import argparse
from tools.uncertainty_dataset import build_dataset,DEFAULT_DATASET

if __name__=='__main__':
    p=argparse.ArgumentParser(description='Build explicit partial-evidence views offline.')
    p.add_argument('--source',default='data/architecture_v6/tasks.json');p.add_argument('--output',default=DEFAULT_DATASET)
    a=p.parse_args();print(build_dataset(a.source,a.output))
