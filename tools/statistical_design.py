"""Offline precision planning, never an observed power or performance result."""
import math
from collections import Counter, defaultdict

VERSION = 'precision_design_v1'
DEFAULT_TARGET_POINTS = 20.0


def positive_number(value, name):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError(name + ' must be a finite positive number')
    return float(value)


def independent_count(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError('Independent unit count must be a positive integer')
    return value


def hoeffding_half_width(units, alpha=.05, range_points=200):
    """Two-sided bound for a mean of independent bounded paired effects.

    A paired accuracy difference is in [-100,100], hence range 200.
    Independence is an assumption, NOT established by having different IDs.
    """
    independent_count(units)
    if not 0 < alpha < 1:
        raise ValueError('alpha must lie strictly between zero and one')
    width = positive_number(range_points, 'Range')
    return width * math.sqrt(math.log(2 / alpha) / (2 * units))


def required_units(half_width_points, alpha=.05):
    target = positive_number(half_width_points, 'Precision target')
    if not 0 < alpha < 1:
        raise ValueError('alpha must lie strictly between zero and one')
    return math.ceil(200 ** 2 * math.log(2 / alpha) / (2 * target ** 2))


def precision_design(cases, repetitions, precision_target_points=DEFAULT_TARGET_POINTS):
    """Describe the selected finite panel; no predicted intervals or power.

    Bounds apply only to a binary binding endpoint with both classes in every
    family, making its equal-family BA difference a mean of bounded differences.
    Other endpoint weightings require separate design/analysis.
    """
    independent_count(repetitions)
    target = positive_number(precision_target_points, 'Precision target')
    if target > 100:
        raise ValueError('Precision target must be at most 100 percentage points')
    if not cases or len({c['scenario_id'] for c in cases}) != len(cases):
        raise ValueError('Precision design requires nonempty unique selected cases')
    families = defaultdict(list)
    for case in cases:
        if case.get('scenario_type') == 'binding':
            families[case['family_id']].append(case)
    supports = {f: Counter('positive' if c.get('ground_truth_correlated') is True else
                           'negative' if c.get('ground_truth_correlated') is False else 'unknown'
                           for c in group) for f, group in sorted(families.items())}
    binary_panel = bool(supports) and all(s['positive'] and s['negative'] and not s['unknown'] for s in supports.values())
    family_count = len(families)
    bound = hoeffding_half_width(family_count) if binary_panel else None
    return {
        'version': VERSION,
        'objective': 'estimate_prespecified_paired_difference',
        'precision_target_half_width_points': target,
        'target_origin': 'Engineering reporting target for a coarse semester comparison; configurable before final sealing, not a professor-approved useful-effect margin.',
        'target_interpretation': 'Report whether the final paired interval half-width meets this target. A miss is imprecise; never add runs or cases in response to final effects.',
        'minimum_useful_effect_points': None, 'equivalence_margin_points': None,
        'power_claim_authorized': False, 'practical_benefit_claim_authorized': False,
        'selected_cases': len(cases), 'selected_family_ids': sorted({c['family_id'] for c in cases}),
        'binding_cases': sum(len(g) for g in families.values()),
        'binding_families': family_count, 'binding_family_class_support': dict(supports),
        'planned_repetitions': repetitions,
        'independent_case_count': None,
        'sampling_scope': 'Constructed convenience panel; distinct family IDs are grouping units, not proof of independent sampling or population representativeness.',
        'repetition_scope': 'Repetitions measure serving/model variation on the same cases; they do not multiply the number of independent families. Three runs are a minimum variability check, not a precision guarantee.',
        'binary_binding_mean_bound_applicable': binary_panel,
        'bound_endpoint': 'Binary binding family-macro balanced-accuracy contrast only; not uncertainty-state, all-view joint correctness or pooled-component accuracy.',
        'conditional_hoeffding_95_half_width_points': bound,
        'conditional_bound_scope': 'Worst-case planning sensitivity, assuming independent bounded family-average paired effects. Does not establish that synthetic families are independently sampled; excludes shared serving/run drift. Not an observed interval, MDE or achieved precision.',
        'conditional_required_independent_families': required_units(target) if binary_panel else None,
        'precision_sensitivity': [{'half_width_points': h, 'conditional_required_independent_families': required_units(h)} for h in (10, 20, 30, 50)],
        'repetition_cost_sensitivity': [
            {'repetitions': r, 'case_arm_attempts': len(cases)*3*r,
             'logical_calls_without_repairs_upper_bound': len(cases)*18*r,
             'schema_calls_upper_bound': len(cases)*36*r,
             'independent_family_count_is_not_multiplied': True}
            for r in sorted({3, 6, 10, repetitions})],
        'pilot_gate': 'Run development feasibility pilot, inspect failures/tokens/latency and affordability, then choose repetitions/precision target before final sealing. One-family pilot cannot estimate between-family variation or reliable power. Expand only genuinely new reviewed mechanisms/groups, never seeds alone.',
        'final_gate': 'Report all planned runs, paired family/run uncertainty, family and run sensitivity, negative-control effects and target attainment. No final-result-driven extension, equivalence, deployment accuracy or practical-benefit claim.',
        'bound_reference': 'https://www.cs.rpi.edu/academics/courses/spring06/random/hoefding.pdf',
    }
