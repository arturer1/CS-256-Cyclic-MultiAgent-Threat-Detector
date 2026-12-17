import argparse
from tools.temporal_dataset import build_dataset,DEFAULT_DATASET

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--source',default='data/architecture_v2/tasks.json');p.add_argument('--output',default=DEFAULT_DATASET)
    a=p.parse_args();print(build_dataset(a.source,a.output).resolve())
