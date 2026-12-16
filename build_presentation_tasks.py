import argparse
from tools.presentation_dataset import build_dataset

if __name__=='__main__':
    parser=argparse.ArgumentParser(description='Build immutable paired views of retained synthetic cases; no model calls or collection.')
    parser.add_argument('--source',default='data/architecture_v7/tasks.json')
    parser.add_argument('--output',default='data/architecture_presentation_v2/tasks.json')
    args=parser.parse_args();print(build_dataset(args.source,args.output))
