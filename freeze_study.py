"""Create/check immutable study plans offline; explicitly run a plan when ready."""
import argparse
import json
from dotenv import load_dotenv
from tools.study import freeze, validate_lock, run
from tools.investigation_budget import DEFAULT_MAX_INQUIRIES


def main():
    load_dotenv()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=('freeze', 'check', 'run'))
    p.add_argument('plan')
    p.add_argument('--stage', choices=('pilot', 'final'), default='pilot')
    p.add_argument('--dataset')
    p.add_argument('--repetitions', type=int)
    p.add_argument('--seed', type=int, default=1931)
    p.add_argument('--acknowledge-inspected', action='store_true')
    p.add_argument('--output-dir')
    p.add_argument('--max-iterations',type=int)
    p.add_argument('--max-inquiries',type=int)
    from tools.advice_stress import PROFILES
    p.add_argument('--advice-profile',choices=PROFILES)
    p.add_argument('--precision-target-points',type=float)
    a = p.parse_args()
    if a.action!='freeze' and (a.max_iterations is not None or a.max_inquiries is not None or a.advice_profile is not None or a.precision_target_points is not None):
        p.error('Budget/profile flags apply only to freeze; run/check use the immutable plan settings')
    try:
        if a.action == 'freeze':
            result = freeze(a.plan, dataset=a.dataset, stage=a.stage, repetitions=a.repetitions,
                            seed=a.seed, acknowledge_inspected=a.acknowledge_inspected,
                            max_iterations=a.max_iterations if a.max_iterations is not None else 12,
                            max_inquiries=a.max_inquiries if a.max_inquiries is not None else DEFAULT_MAX_INQUIRIES,
                            advice_profile=a.advice_profile or 'none',
                            precision_target_points=a.precision_target_points if a.precision_target_points is not None else 20)
        elif a.action == 'check':
            result = validate_lock(a.plan)
        else:
            if not a.output_dir:
                p.error('run requires --output-dir; reuse that same directory to resume')
            result = run(a.plan, a.output_dir)
        print(json.dumps(result, indent=2))
    except (ValueError, KeyError, FileNotFoundError) as exc:
        raise SystemExit('Study preflight failed: '+str(exc))


if __name__ == '__main__':
    main()
