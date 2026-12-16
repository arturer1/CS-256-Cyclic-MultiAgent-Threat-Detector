"""Review saved agent reports without rerunning detector inference."""
import argparse
from dotenv import load_dotenv
from judge.runner import judge_saved_run

if __name__ == "__main__":
    load_dotenv()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_directory")
    parser.add_argument("--dry-run",action="store_true",help="Export blinded judge inputs; no model calls or key required")
    parser.add_argument("--seed",type=int,default=42)
    args = parser.parse_args()
    try:
        judge_saved_run(args.run_directory,dry_run=args.dry_run,seed=args.seed)
    except ValueError as exc:
        raise SystemExit(f"Judge preflight failed: {exc}")
