"""Construct a new synthetic mechanism or native-renderer transfer cohort offline."""
import argparse
from tools.generalization_dataset import build_dataset


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cohort', choices=('mechanism', 'renderer'), required=True)
    parser.add_argument('--output')
    args = parser.parse_args()
    print(build_dataset(args.cohort, args.output))


if __name__ == '__main__':
    main()
