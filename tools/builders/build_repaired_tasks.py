"""Build the action-scope repair as an immutable successor, without model calls."""
import argparse
from tools.controlled_dataset import build_dataset,DEFAULT_DATASET

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',default='data/architecture_v1/tasks.json')
    parser.add_argument('--output',default=DEFAULT_DATASET)
    args=parser.parse_args()
    print(build_dataset(args.source,args.output).resolve())
