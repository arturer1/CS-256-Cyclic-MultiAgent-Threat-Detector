import argparse
from tools.raw_observation_dataset import build_dataset,DEFAULT_DATASET

if __name__=='__main__':
    p=argparse.ArgumentParser(description='Build raw synthetic HTTP evidence offline, preserving originals.')
    p.add_argument('--source',default='data/architecture_v5/tasks.json');p.add_argument('--output',default=DEFAULT_DATASET)
    a=p.parse_args();print(build_dataset(a.source,a.output))
