"""Analyze all planned frozen-study repetitions offline; never rerun models."""
import argparse
import json
from pathlib import Path
from dotenv import load_dotenv
from tools.study_results import read_study
from tools.repeated_analysis import summarize_repetitions


def analyze(plan_path,run_dir):
    plan,cases,rows,coverage=read_study(plan_path,run_dir)
    result=summarize_repetitions(plan,cases,rows)
    from tools.order_metrics import summarize as order_summary
    result['execution_order_diagnostics']=order_summary(plan,cases,rows)
    result.update(study_lock_sha256=plan['lock_sha256'],study_role=plan['study_role'],stage=plan['stage'],execution_coverage=coverage,
        empirical_inference_status='offline_fixture' if coverage['offline_fixture_rows'] else 'incomplete_planned_study' if not coverage['all_planned_units_terminal'] else 'descriptive_pilot' if plan['stage']=='pilot' else 'conditional_estimation_requires_trace_review')
    if plan.get('workflow_scope_binding'):
        result['workflow_scope_binding']=plan['workflow_scope_binding']
        if plan['stage']=='final' and result['empirical_inference_status']=='conditional_estimation_requires_trace_review':
            result['empirical_inference_status']='conditional_workflow_estimate_requires_trace_review'
    return result


def markdown(result):
    d=result['endpoint_results']['primary']['contrasts']['cyclic_minus_baseline_revise']
    lines=['# Frozen study estimation report','',f"Status: **{result['empirical_inference_status']}**. Scientific claims are not automatically authorized.",'',
        f"Primary endpoint: `{result['primary_endpoint']}`. Contrast: cyclic minus independent revision.",
        f"Observed paired difference: **{d['cyclic_minus_comparator_points']:.2f} percentage points**.",
        f"Nominal crossed family/run 95% resampling interval: **{d['crossed_95_percent_interval_points']}**.",'',
        f"Planned repetitions: {d['runs']}; constructed family groups: {d['family_groups']}. Variants/views are dependent and are not additional independent incidents.",'',
        f"Execution ledger: `{result['execution_coverage']['ledger_state_counts']}`; all units terminal: {result['execution_coverage']['all_planned_units_terminal']}.",'',
        'These are conditional resampling sensitivities under stated exchangeability assumptions. Three runs and constructed convenience families do not establish nominal coverage, production generalization, practical benefit or equivalence. Crossing zero is inconclusive. Degenerate intervals are not proof of exact certainty.',
        f"Degenerate effect matrix: {d['degenerate_effect_matrix']}. Conservative independent-run bounded sensitivity: {d['conservative_independent_run_mean_95_bound_points']}.",'',
        '| Planned run | Paired effect, points |','|---|---:|']
    lines += [f'| {i} | {v:.2f} |' for i,v in enumerate(d['per_run_effect_points'],1)]
    lines += ['',f"Family-only interval: {d['family_only_95_percent_interval_points']}; run-only interval: {d['run_only_95_percent_interval_points']}.",
        f"Leave-one-run-out effects: {d['leave_one_run_out_effect_points']}.",f"Leave-one-family-out effects: {d['leave_one_family_out_effect_points']}.",'',
        f"Resampling simulation endpoint spreads: lower {d['interval_simulation_stability']['lower_endpoint_spread_points']}, upper {d['interval_simulation_stability']['upper_endpoint_spread_points']} points. These check simulation noise, not coverage.",'',
        f"Numerical half-width target: {result['precision_target_half_width_points']} points; observed nominal half-width: {result['observed_interval_half_width_points']}; numerical target met: {result['precision_target_met']}. This is not achieved-coverage or power evidence.",'',
        'Secondary/control endpoints are descriptive; lower false-link rates must be considered with correct rejection and unanswered rates. Inspect all per-repetition source, fairness, backend, completion, output-quality, cost and timing diagnostics before interpreting architecture differences.',
        '', '| Endpoint | Contrast | Effect, points | Nominal crossed interval |',
        '|---|---|---:|---|']
    for endpoint, values in result['endpoint_results'].items():
        for contrast, effect in values.get('contrasts', {}).items():
            lines.append(f"| {endpoint} | {contrast} | {effect['cyclic_minus_comparator_points']:.2f} | {effect['crossed_95_percent_interval_points']} |")
    lines += ['',f"Frozen study identity: `{result['study_lock_sha256']}`. Scope: {result['scope']}",'']
    order=result['execution_order_diagnostics']
    if result.get('workflow_scope_binding'):
        lines += ['', 'This is all-attempt workflow performance: every planned mistake, abstention and execution failure remains included. The contrast includes realized completion, repair/retry behavior and observed serving conditions. Historical development usability targets remain diagnostics, not a successful-case filter. It does not isolate reasoning quality or establish pure model speed. Source/protocol identity mismatches still limit intended attribution; unknown costs remain unknown.','']
    lines += [f"Order diagnostics: {len(order['observed_order_reversals'])} timestamp reversals; {order['missing_start_timestamps']} missing start times; {order['missing_session_ids']} missing runtime session IDs. Inspect planned exposure and ancillary position/time/backend cells in the JSON report. These cells do not correct provider drift or replace the primary estimand.",'']
    return '\n'.join(lines)


def main():
    load_dotenv();p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('plan');p.add_argument('--run-dir',required=True);p.add_argument('--output',required=True);p.add_argument('--report')
    a=p.parse_args();result=analyze(a.plan,a.run_dir)
    if a.report and Path(a.output).resolve()==Path(a.report).resolve():raise ValueError('JSON and report paths must differ')
    if Path(a.output).exists() or (a.report and Path(a.report).exists()):raise ValueError('Analysis outputs are immutable; choose new paths')
    Path(a.output).parent.mkdir(parents=True,exist_ok=True)
    with Path(a.output).open('x',encoding='utf-8') as stream:json.dump(result,stream,indent=2)
    if a.report:
        Path(a.report).parent.mkdir(parents=True,exist_ok=True)
        with Path(a.report).open('x',encoding='utf-8') as stream:stream.write(markdown(result))
    print(json.dumps({'analysis':a.output,'status':result['empirical_inference_status'],'planned_units':result['execution_coverage']['planned_units']},indent=2))


if __name__=='__main__':main()
