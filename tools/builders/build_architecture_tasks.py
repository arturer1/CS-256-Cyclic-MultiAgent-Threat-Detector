"""Build an additional frozen architecture benchmark; preserve existing datasets."""
import argparse
import json
from tools.architecture_dataset import DEFAULT_DATASET, build_dataset


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default=DEFAULT_DATASET)
    parser.add_argument('--seed', type=int, default=1931)
    args = parser.parse_args()
    path = build_dataset(args.output, args.seed)
    print(f'Dataset: {path.resolve()}')
    print(json.dumps(json.loads(path.with_suffix('.manifest.json').read_text(encoding='utf-8')), indent=2))
