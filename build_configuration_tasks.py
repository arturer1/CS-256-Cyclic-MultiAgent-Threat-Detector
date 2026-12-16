import argparse
from tools.configuration_dataset import build_dataset

if __name__=='__main__':
    parser=argparse.ArgumentParser(description='Build the immutable finite configuration grid without models or live tools.')
    parser.add_argument('--output',default='data/architecture_configuration_v2/tasks.json')
    parser.add_argument('--revision',type=int,choices=(1,2),default=2)
    args=parser.parse_args();print(build_dataset(args.output,revision=args.revision))
