"""One evaluation protocol for both architectures, with reusable observations."""
import csv
import hashlib
import json
import os
import time
import uuid
from itertools import permutations
from pathlib import Path
from datetime import datetime, timezone

from dotenv import load_dotenv
from tools.analysis_engine import prepare
from tools.audit import audit_sink, start_sink, transport_sink, exception_details, sanitize_error
from tools.reporting import ScenarioRecorder
from tools.corpus_validation import validate_holdout
from tools.dataset_validation import validate_dataset
from tools.evaluation import parse_detection_decision, parse_correlation_decision, validated_incident,parse_final_decision
from tools.token_tracker import aggregate_token_usage
from tools.workflow import build_investigation_graph
from tools.integrated_evaluation import bound_cases
from tools.ip_property_evaluation import property_prediction, property_metrics
from tools.ip_property_reference import reference_assessment
from tools.investigation_budget import DEFAULT_MAX_INQUIRIES

TASKS = {"email_analysis": "email", "log_analysis": "log", "ip_analysis": "ip"}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def assemble_inputs(scenario):
    inputs = {}
    for event in scenario["events"]:
        domain = TASKS[event["task_type"]]
        if domain in inputs:
            raise ValueError(f"Multiple {domain} events in one scenario are unsupported; split into sessions")
        inputs[domain] = event["input_data"]
    if not inputs:
        raise ValueError("Scenario has no input events")
    return inputs


def snapshot_signature():
    config = {k: os.getenv(k, "") for k in ("SCAN_ALLOWED_CIDRS", "SCAN_PROFILE", "SCAN_MAX_HOSTS", "EMAIL_INDEX_PATH", "LOG_BACKEND", "ELASTICSEARCH_URL", "ELASTICSEARCH_INDEX")}
    index = Path(os.getenv("EMAIL_INDEX_PATH", "faiss_index"))
    for name in ("index.faiss", "index.pkl", "corpus_hashes.json"):
        path = index / name
        config[name] = hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None
    fixture = os.getenv("THREAT_TOOL_FIXTURES")
    config["tool_fixture_hash"] = hashlib.sha256(Path(fixture).read_bytes()).hexdigest() if fixture else None
    config["preprocessing_code"] = {name: hashlib.sha256(Path(name).read_bytes()).hexdigest()
                                    for name in ("tools/email_parsers.py", "tools/log_processors.py", "tools/log_sources.py", "tools/nmap_scanner.py", "tools/evidence.py", "agents/email_agent.py")}
    return digest(config)


def observations(inputs, cache, signature,timings=None):
    prepared = {}
    for domain, value in inputs.items():
        domain_started=time.perf_counter()
        source_hash = None
        if domain == "log" and Path(value).is_file():
            source_hash = hashlib.sha256(Path(value).read_bytes()).hexdigest()
        key = digest([domain, value, source_hash, signature])
        fresh=key not in cache
        try:
            if fresh:
                data, evidence = prepare(domain, value)
                cache[key] = {"structured_data": data, "evidence": evidence}
            prepared[domain] = cache[key]
        finally:
            if timings is not None:timings.append({'domain':domain,'mode':'fresh_collection_and_preparation' if fresh else 'cached_observation_lookup',
                'elapsed_seconds':time.perf_counter()-domain_started,'completed':domain in prepared})
    return prepared


def metric(rows, prediction, truth):
    known = [r for r in rows if r.get(prediction) is not None and isinstance(r.get(truth),bool)]
    tp = sum(r[prediction] is True and r[truth] for r in known)
    tn = sum(r[prediction] is False and not r[truth] for r in known)
    fp = sum(r[prediction] is True and not r[truth] for r in known)
    fn = sum(r[prediction] is False and r[truth] for r in known)
    def percent(a, b):
        return 100 * a / b if b else None
    return {"attempted": len(rows), "scored": len(known), "unscorable": len(rows)-len(known),
            "tp": tp, "tn": tn, "fp": fp, "fn": fn,
            "accuracy": percent(tp+tn, len(known)), "precision": percent(tp, tp+fp),
            "recall": percent(tp, tp+fn), "f1": percent(2*tp, 2*tp+fp+fn), "fpr": percent(fp, fp+tn)}


def run_evaluation(architectures=("baseline",), json_path=None,
                   output_dir="reports", snapshot_file="reports/evaluation_tool_snapshots_v3.json", judge_enabled=False,dry_run=False,
                   split=None, revision_control=False, references_only=False, link_truth_path=None,suite=None,legacy_output=False,
                   execution=None,max_iterations=12,max_inquiries=DEFAULT_MAX_INQUIRIES,advice_profile='none'):
    evaluation_started=time.perf_counter()
    load_dotenv()
    from tools.advice_stress import policy as advice_policy,advice_sink
    advice_experiment=advice_policy(advice_profile)
    if advice_profile!='none' and references_only:
        raise ValueError('Reference-only mode has no agent advice to perturb')
    from tools.investigation_budget import policy as budget_policy
    investigation_budget = budget_policy(max_iterations,max_inquiries)
    from tools.evaluation_suites import resolve_dataset,suite_for,default_link_truth,identity
    json_path=resolve_dataset(json_path,suite)
    if legacy_output and link_truth_path:raise ValueError('Choose either legacy output or explicit link truth')
    if references_only and judge_enabled:
        raise ValueError('Reference-only runs do not produce agent reports for judging; omit --judge')
    if not architectures or len(set(architectures)) != len(architectures):
        raise ValueError('Choose distinct architecture names')
    if revision_control:
        from tools.revision_control import ARMS, POLICY
        if set(architectures) != set(ARMS):
            raise ValueError('Revision control requires baseline, baseline_revise and cyclic')
    elif any(name not in ('baseline', 'cyclic') for name in architectures):
        raise ValueError('baseline_revise requires the three-arm revision-control profile')
    judge_config = None
    if judge_enabled and not dry_run:
        from judge.config import JudgeConfig
        judge_config = JudgeConfig.from_env()  # fail before detector spending if misconfigured
    if not Path(json_path).is_file():
        raise ValueError(f"Missing dataset {json_path}. Specify a task file with --dataset, such as data/architecture_v7/tasks.json.")
    source_raw=Path(json_path).read_bytes()
    scenarios = json.loads(source_raw)
    selected_suite=suite_for(scenarios,suite)
    if references_only and selected_suite!='controlled':raise ValueError('Reference-only mode requires a controlled suite')
    validate_dataset(scenarios, json_path)
    if not isinstance(scenarios, list) or not all("events" in s for s in scenarios):
        raise ValueError("Use labeled scenario-format data; legacy flat tasks require explicit conversion")
    if not all(isinstance(s.get(k), bool) or (s.get('schema_version') in (5,11) and s.get(k) is None) for s in scenarios for k in ("ground_truth_malicious", "ground_truth_correlated")):
        raise ValueError("Every scenario needs explicit binary truth or uncertainty permitted by its validated protocol")
    frozen = {}
    all_scenarios = scenarios
    from tools.evaluation_suites import PROTOCOLS
    architecture_dataset = all(s.get('schema_version') in PROTOCOLS for s in scenarios)
    if advice_profile!='none' and (not architecture_dataset or not revision_control):
        raise ValueError('Advice stress requires a controlled three-arm revision-control run')
    if advice_profile!='none' and any('evaluation_labels' not in s for s in scenarios):
        raise ValueError('Advice stress requires explicit formal endpoint annotations')
    controlled_protocol = PROTOCOLS.get(scenarios[0].get('schema_version'),'architecture_v1')
    uncertainty=controlled_protocol=='raw_http_uncertainty_v1'
    native=controlled_protocol=='source_identity_policy_v1'
    presentation=controlled_protocol=='raw_http_presentation_v1'
    evidence_aware=uncertainty or native or presentation
    if evidence_aware and legacy_output:raise ValueError('This component requires the explicit evidence-aware output contract')
    if references_only and not architecture_dataset:
        raise ValueError('Reference-only mode requires a supported controlled dataset and its development split')
    if architecture_dataset:
        from tools.architecture_dataset import validate_dataset as validate_architecture_dataset
        if controlled_protocol == 'architecture_v2':
            from tools.controlled_dataset import validate_dataset as validate_architecture_dataset
        elif controlled_protocol == 'architecture_v3':
            from tools.temporal_dataset import validate_dataset as validate_architecture_dataset
        elif controlled_protocol == 'architecture_v4':
            from tools.receipt_dataset import validate_dataset as validate_architecture_dataset
        elif controlled_protocol == 'raw_http_policy_v1':
            from tools.raw_observation_dataset import validate_dataset as validate_architecture_dataset
        elif uncertainty:
            from tools.uncertainty_dataset import validate_dataset as validate_architecture_dataset
        elif native:
            from tools.generalization_dataset import validate_dataset as validate_architecture_dataset
        elif presentation:
            from tools.presentation_dataset import validate_dataset as validate_architecture_dataset
        frozen = validate_architecture_dataset(scenarios, json_path)
        split = split or 'development'
        scenarios = [s for s in scenarios if s['split'] == split]
        if not scenarios:
            raise ValueError(f'No scenarios in split {split}')
        # Canonical frozen inputs have empty retrieval context; neither an index
        # nor ambient fixture settings are used in this protocol.
    else:
        if split is not None:
            raise ValueError('--split requires the architecture benchmark dataset')
        validate_holdout(scenarios)
    evidence_preflight=None
    if architecture_dataset:
        from tools.evidence_policy import preflight as evidence_preflight_check
        evidence_preflight=evidence_preflight_check(frozen)
    reference_fit = None
    if architecture_dataset:
        from tools.reference_baselines import fit_majority,public_observations
        reference_fit = fit_majority(all_scenarios)
        if controlled_protocol=='raw_http_policy_v1':
            from tools.shortcut_baselines import fit
            reference_fit['superficial_features']=fit(all_scenarios,{s['scenario_id']:public_observations(assemble_inputs(s),frozen[s['scenario_id']]) for s in all_scenarios})
        if uncertainty:
            from tools.uncertainty_metrics import fit_state_majority
            reference_fit['operational_state_majority']=fit_state_majority(all_scenarios)
    link_truth=None
    if link_truth_path is None and not legacy_output:link_truth_path=default_link_truth(json_path)
    if link_truth_path:
        if controlled_protocol not in ('architecture_v4','raw_http_policy_v1','raw_http_uncertainty_v1','source_identity_policy_v1','raw_http_presentation_v1'):raise ValueError('Exact interaction scoring requires a supported receiver-timed or raw HTTP dataset')
        from tools.link_evaluation import load_link_truth
        link_truth=load_link_truth(link_truth_path,json_path,all_scenarios,frozen)
    if (native or presentation) and link_truth is None:
        raise ValueError('This supporting evaluation requires its source-bound exact-interaction sidecar')
    # All scored grounded components explicitly state association certainty.
    # Legacy Incident/GroundedIncident remain readable; old outputs are never
    # reinterpreted as the new contract or promoted to definite negatives.
    evidence_aware = evidence_aware or link_truth is not None
    proposal_coverage=None
    if link_truth is not None:
        from tools.proposal_metrics import coverage
        proposal_coverage=coverage(all_scenarios,frozen,link_truth)
    bindings=bound_cases(scenarios)
    if execution:
        if not architecture_dataset or not revision_control or judge_enabled or references_only:
            raise ValueError('Frozen studies require the controlled three-arm detector profile without judging')
        from tools.study import validate_lock
        checked=validate_lock(execution['path'])
        if checked['lock_sha256']!=execution['plan']['lock_sha256']:
            raise ValueError('Execution plan changed')
        if checked.get('investigation_budget')!=investigation_budget:
            raise ValueError('Investigation budget differs from frozen study')
        if checked.get('evidence_policy')!=evidence_preflight:
            raise ValueError('Evidence-access policy differs from frozen study')
        from tools.proposal_metrics import DEFINITION,VALIDATION_POLICY
        if checked.get('proposal_policy')!={'definition':DEFINITION,'validation':VALIDATION_POLICY}:
            raise ValueError('Proposal-validation policy differs from frozen study')
        if checked.get('advice_stress')!=advice_experiment:
            raise ValueError('Advice-stress profile differs from frozen study')
        from tools.study import ROOT
        if Path(json_path).resolve()!=(ROOT/checked['dataset']).resolve() or Path(link_truth_path).resolve()!=(ROOT/checked['annotation']).resolve():
            raise ValueError('Execution data or annotation differs from frozen study')
        schedule=checked['schedule'][str(execution['repetition'])]
        cases_by_id={s['scenario_id']:s for s in scenarios}
        if not set(checked['case_ids'])<=set(cases_by_id):raise ValueError('Study cases missing from requested split')
        scenarios=[cases_by_id[item['scenario_id']] for item in schedule]
    run_identity=identity(json_path,all_scenarios,scenarios,split,architectures,revision_control,link_truth_path)
    run_identity['execution_mode']='preflight' if dry_run else 'references_only' if references_only else 'agents'
    run_identity['investigation_budget']=investigation_budget
    run_identity['evidence_policy']=evidence_preflight
    from tools.proposal_metrics import DEFINITION,VALIDATION_POLICY
    run_identity['proposal_policy']={'definition':DEFINITION,'validation':VALIDATION_POLICY if link_truth else 'legacy_required_cooccurrence_v1'}
    run_identity['advice_stress']=advice_experiment
    from tools.backend_metrics import VERSION as BACKEND_POLICY
    run_identity['backend_provenance_policy']=BACKEND_POLICY
    from tools.output_quality import VERSION as QUALITY_POLICY
    run_identity['output_quality_policy']=QUALITY_POLICY
    from tools.resource_usage import VERSION as USAGE_POLICY
    run_identity['resource_usage_policy']=USAGE_POLICY
    from tools.runtime_timing import VERSION as TIMING_POLICY
    run_identity['runtime_timing_policy']=TIMING_POLICY
    from tools.completion_metrics import VERSION as COMPLETION_POLICY
    run_identity['completion_strata_policy']=COMPLETION_POLICY
    from tools.redaction import VERSION as REDACTION_POLICY
    run_identity['redaction_policy']=REDACTION_POLICY
    from tools.task_interface import policy as interface_policy
    run_identity['task_interface_policy']=interface_policy()
    if run_identity['source_file_sha256']!=hashlib.sha256(source_raw).hexdigest():
        raise ValueError('Dataset changed during preflight; no run started')
    if dry_run:
        preview={'scenarios':len(scenarios),'bound_ip_cases':len(bindings),'architectures':list(architectures),
                 'known_detection_truth':sum(isinstance(s['ground_truth_malicious'],bool) for s in scenarios),
                 'known_correlation_truth':sum(isinstance(s['ground_truth_correlated'],bool) for s in scenarios),
                 'property_input_hashes':{sid:item['case']['input_sha256'] for sid,item in bindings.items()},
                 'dry_run':True,'judge_requested':judge_enabled,'evaluation_identity':run_identity}
        preview['proposal_coverage']=proposal_coverage['summary'] if proposal_coverage else None
        if architecture_dataset:
            preview.update(split=split, frozen_source_cases=len(scenarios),
                           families=len({s['family_id'] for s in scenarios}),
                           protocol=controlled_protocol, independent_review='unavailable; policy-conditional simulation scope')
        if revision_control:
            preview['revision_control'] = {'policy': POLICY, 'primary_contrast': 'cyclic_minus_baseline_revise',
                'revision_opportunities_per_available_specialist': 1,
                'logical_calls_for_three_available_sources': {'baseline': 4, 'baseline_revise': 7, 'cyclic': 7},
                'physical_compute_equal': False}
        preview['reference_baselines'] = {'availability':'enabled' if architecture_dataset else 'unsupported_protocol',
            'fit':reference_fit, 'references_only':references_only,
            'reason':'Frozen controlled public observations and development-only majority fit.' if architecture_dataset else 'Legacy protocol has no reviewed public adapter/disjoint development fit; no reference answer is invented.'}
        preview['interaction_scoring']={'enabled':link_truth is not None,'output_contract':run_identity['output_contract'],
                                       'truth_file':str(link_truth_path) if link_truth else None}
        if native:
            manifest=json.loads(Path(json_path).with_suffix('.manifest.json').read_text())
            preview['generalization']={'cohort':manifest['cohort'],'study_role':'supporting_finite_configuration_grid' if manifest['cohort']=='configuration' else 'supporting_exploratory_generalization',
                'native_evidence_preserved':True,'detection_class_balance':'all positive; balanced detection not assessed',
                'scope':'Finite configuration grid; source-instance holdout with shared condition factors. Consult revision: v1 partitions cells; v2 repeats the full grid in every split. No independent incident or external transfer claim.' if manifest['cohort']=='configuration' else 'Declared synthetic group exclusion only; no pooling with C02/C09 or unseen real-attack claim.'}
        if presentation:
            manifest=json.loads(Path(json_path).with_suffix('.manifest.json').read_text())
            preview['presentation']={'views':manifest['views'],'base_scenarios_in_selected_split':len(scenarios)//len(manifest['views']),
                'study_role':'supporting_paired_presentation','derivatives_are_independent':False,
                'scope':'Predeclared finite source-equivalent views; no pooling with primary or other supporting components.'}
        preview['preflight_elapsed_seconds']=time.perf_counter()-evaluation_started
        print(json.dumps(preview,indent=2));return preview
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    snapshots = Path(snapshot_file)
    cache = json.loads(snapshots.read_text(encoding="utf-8")) if snapshots.exists() and not architecture_dataset else {}
    signature = digest({'dataset': digest(scenarios), 'frozen_preparation_code': hashlib.sha256(Path('tools/architecture_dataset.py').read_bytes()).hexdigest()}) if architecture_dataset else snapshot_signature()
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + uuid.uuid4().hex[:8]
    if execution:
        run_id='repetition_'+str(execution['repetition']).zfill(3)
        run_identity.update(study_lock_sha256=execution['plan']['lock_sha256'],
                            repetition=execution['repetition'],study_state='locked_'+execution['plan']['stage'])
    run_identity['run_id']=run_id
    run_dir=output/run_id;run_dir.mkdir(parents=True,exist_ok=True)
    identity_path=run_dir/'evaluation_identity.json'
    if execution and identity_path.exists() and json.loads(identity_path.read_text(encoding='utf-8'))!=run_identity:
        raise ValueError('Cannot resume a different run identity')
    identity_path.write_text(json.dumps(run_identity,indent=2),encoding='utf-8')
    if proposal_coverage is not None:
        (run_dir/'proposal_coverage.json').write_text(json.dumps(proposal_coverage,indent=2),encoding='utf-8')
    timing_session={'version':TIMING_POLICY,'session_id':uuid.uuid4().hex,'evaluation_identity':run_identity,
        'preflight_and_initial_metadata_seconds':time.perf_counter()-evaluation_started,
        'shared_preparation_seconds':0.,'new_attempt_wall_seconds':0.,'resume_check_seconds':0.,'new_attempts':0,'reused_attempts':0,
        'client_orchestration_concurrency':1,
        'scope':'This invocation of the evaluation function, excluding interpreter/import startup and the final timing-artifact writes. Shared source preparation/reference work counted once, not charged to each arm. Per-arm timers exclude their final timing checkpoint/ledger commit; those and stdout remain in whole-session/loop time. Serial orchestration is not backend hardware concurrency or operational throughput.'}
    def save_runtime(status):
        from tools.reporting import write_json
        timing_session['status']=status
        timing_session['evaluation_function_observed_seconds']=time.perf_counter()-evaluation_started
        (run_dir/'runtime_sessions').mkdir(exist_ok=True)
        write_json(run_dir/'runtime_sessions'/(timing_session['session_id']+'.json'),timing_session)
        write_json(run_dir/'runtime_timing.json',timing_session)
    save_runtime('initialized')
    reference_started=time.perf_counter()
    reference_results, reference_summary = None, None
    if architecture_dataset:
        from tools.reference_baselines import public_observations, run_references, write_references
        publics = {s['scenario_id']: public_observations(assemble_inputs(s), frozen[s['scenario_id']]) for s in scenarios}
        reference_results, reference_summary = run_references(scenarios, publics, reference_fit, digest(scenarios), split)
        reference_summary['evaluation_identity']=run_identity
        for reference_rows in reference_results.values():
            for reference_row in reference_rows:reference_row['evaluation_identity']=run_identity
        write_references(output/run_id/'references',reference_results,reference_summary)
        if references_only:
            timing_session['reference_prediction_scoring_export_seconds']=time.perf_counter()-reference_started
            save_runtime('references_only_complete')
            print(json.dumps({'run_id':run_id,'references_only':True,'split':split,'cases':len(scenarios),
                              'reference_summary':str((output/run_id/'references/summary.json').resolve()),
                              'evaluation_identity':run_identity,
                              'real_model_calls':0,'live_tool_calls':0},indent=2))
            return reference_summary
    timing_session['reference_prediction_scoring_export_seconds']=time.perf_counter()-reference_started if architecture_dataset else None
    setup_started=time.perf_counter()
    from tools.study import runtime_configuration
    declared_routing=runtime_configuration()['routing']
    results = {}
    print('Evaluation: '+run_identity['suite']+'/'+run_identity['protocol']+'; '+str(split or 'legacy')+
          '; '+str(len(scenarios))+'/'+str(len(all_scenarios))+' cases; '+run_identity['output_contract']+
          '; source SHA256 '+run_identity['source_file_sha256'])
    models = {name: build_investigation_graph(name == 'cyclic', revision_control=True)
              if revision_control and name != 'baseline' else build_investigation_graph(name == 'cyclic')
              for name in architectures}
    if revision_control:
        manifest = {'architectures': list(architectures), 'revision_control_policy': POLICY,
                    'primary_contrast': 'cyclic_minus_baseline_revise', 'dataset': str(Path(json_path).resolve()),
                    'dataset_hash': digest(scenarios), 'split': split,
                    'limits': {**investigation_budget, 'reviews_per_available_source': 1},
                    'synthesis_peer_transcripts': False,
                    'output_contract':run_identity['output_contract'],
                    'execution_order_policy': 'cycle_all_six_permutations',
                    'scope': 'Comparison profile metadata; not the complete R08 frozen-study lock.'}
        (output/run_id).mkdir(parents=True, exist_ok=True)
        (output/run_id/'comparison_profile.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    for name in architectures:
        results[name] = []
    timing_session['graph_manifest_setup_seconds']=time.perf_counter()-setup_started
    case_loop_started=time.perf_counter()
    for index, scenario in enumerate(scenarios):
        preparation_started=time.perf_counter();source_timings=[]
        inputs, prepared = {}, {}
        preparation_details = None
        try:
            inputs = assemble_inputs(scenario)
            item=bindings.get(scenario['scenario_id'])
            prepared = frozen[scenario['scenario_id']] if architecture_dataset else observations({k:v for k,v in inputs.items() if not (k=='ip' and item)}, cache, signature,timings=source_timings)
            if item:
                payload=item['payload']
                prepared['ip']={'structured_data':payload['structured_data'],'evidence':payload['evidence']}
            if not architecture_dataset:
                snapshots.parent.mkdir(parents=True, exist_ok=True)
                snapshots.write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding="utf-8")
            preparation_error = None
        except Exception as exc:
            preparation_error = sanitize_error(f"{type(exc).__name__}: {exc}")
            preparation_details = exception_details(exc)
        preparation_seconds=time.perf_counter()-preparation_started
        timing_session['shared_preparation_seconds']+=preparation_seconds
        # Counterbalance execution order in paired runs; primary prompts still identical.
        order = list(tuple(permutations(architectures))[index % 6]) if revision_control else list(architectures) if index % 2 == 0 else list(reversed(architectures))
        if execution:order=execution['plan']['schedule'][str(execution['repetition'])][index]['arms']
        for name in order:
            attempt_started=time.perf_counter()
            identifier = scenario.get("scenario_id", str(index))
            unit=None
            if execution:
                validate_lock(execution['path'])
                ledger=execution['ledger']
                unit=ledger.unit(execution['repetition'],identifier,name)
                if unit['state']!='planned':
                    recovered=ledger.recover(unit)
                    # A process can stop after ledger start but before the first
                    # checkpoint. Restore private scoring metadata, not answers.
                    recovered.setdefault('ground_truth_malicious',scenario['ground_truth_malicious'])
                    recovered.setdefault('ground_truth_correlated',scenario['ground_truth_correlated'])
                    recovered.setdefault('dataset_annotations',{k:scenario[k] for k in ('family_id','scenario_type','split','variant','generalization_groups') if k in scenario})
                    if native:
                        recovered['dataset_annotations'].setdefault('generalization_groups',scenario['generalization_groups'])
                    recovered.setdefault('domain_ground_truth',{})
                    recovered.setdefault('latency_seconds',None)
                    recovered.setdefault('source_status',{d:p['structured_data'].get('status','complete') for d,p in prepared.items()})
                    recovered.setdefault('evaluation_labels',scenario['evaluation_labels'])
                    recovered.setdefault('security_outcomes',scenario['security_outcomes'])
                    recovered.setdefault('error_details',[])
                    recovered.setdefault('http_events',[])
                    recovered.setdefault('evaluation_identity',run_identity)
                    from tools.revision_control import diagnostics
                    recovered['revision_control']=diagnostics(recovered)
                    results[name].append(recovered)
                    timing_session['reused_attempts']+=1
                    timing_session['resume_check_seconds']+=time.perf_counter()-attempt_started
                    continue
                ledger.start(unit,run_dir/name/(str(index).zfill(4)+'.json'))
            row = {"scenario_id": identifier, "ground_truth_malicious": scenario["ground_truth_malicious"],
                   'runtime_session_id':timing_session['session_id'],
                   'evaluation_identity':run_identity,
                   "ground_truth_correlated": scenario["ground_truth_correlated"], "errors": [],
                   "detected": None, "final_detected": None, "correlated": None, "calls": [],'advice_events':[],
                   "http_events": [], "error_details": [],
                   "source_status": {d: p["structured_data"].get("status", "complete") for d,p in prepared.items()},
                   "source_errors": {d: p["structured_data"].get("error") for d,p in prepared.items() if p["structured_data"].get("error")}}
            row['shared_preparation_timing']={'seconds':preparation_seconds,'source_operations':source_timings,
                'mode':'frozen_prepared_source_selection' if architecture_dataset else 'live_or_cached_observations',
                'scope':'Shared once across arms; frozen source reads/validation also occur in preflight. Not a per-arm acquisition charge.'}
            if execution:
                row.update(study_lock_sha256=execution['plan']['lock_sha256'],repetition=execution['repetition'],attempt_state='running')
            if preparation_details:
                row["error_details"].append({"scope": "preparation", **preparation_details})
            row["domain_ground_truth"] = {TASKS[e["task_type"]]: e["is_malicious"] for e in scenario["events"] if isinstance(e.get("is_malicious"), bool)}
            if revision_control:
                row['execution_order'] = list(order)
            row["dataset_annotations"] = {k: scenario[k] for k in ("schema_version", "scenario_type", "ground_truth_rationale", "correlation_definition", "provenance", "split", "family_id", "variant", "generalization_groups", "presentation") if k in scenario}
            binding=bindings.get(scenario['scenario_id'])
            if binding:
                case=binding['case'];payload=binding['payload']
                row['ip_property']={'expected_result':case['expected_result'],'prediction':None,'case_id':case['case_id'],
                    'sample_kind':case['sample_kind'],'split':case['split'],'split_group':case['split_group'],
                    'input_sha256':case['input_sha256'],'request':payload['structured_data']['property_requests'][0],
                    'reference':reference_assessment(payload['structured_data']['property_requests'][0],payload['evidence'])}
            directory = output / run_id / name
            if architecture_dataset:
                from state.label_ontology import controlled_labels
                from state.security_outcomes import controlled_outcomes
                if controlled_protocol != 'architecture_v1':
                    row['evaluation_labels'] = json.loads(json.dumps(scenario['evaluation_labels']))
                    row['security_outcomes'] = json.loads(json.dumps(scenario['security_outcomes']))
                else:
                    row['evaluation_labels'] = controlled_labels(scenario, frozen[scenario['scenario_id']]).model_dump()
                    row['security_outcomes'] = controlled_outcomes(scenario, frozen[scenario['scenario_id']])
            recorder = ScenarioRecorder(directory, index, row,timing_start=attempt_started)
            token = audit_sink.set(recorder.complete)
            start_token = start_sink.set(recorder.start)
            transport_token = transport_sink.set(recorder.transport)
            advice_token=advice_sink.set(recorder.advice)
            started = time.perf_counter()
            logging_before_graph=recorder.logging_seconds
            try:
                if preparation_error:
                    raise ValueError(preparation_error)
                # Copy snapshots; architecture-specific mutations cannot affect its peer.
                state = {"raw_inputs": inputs, "prepared_inputs": json.loads(json.dumps(prepared)),
                         "inquiries": [], "swarm_trace": [], "iteration_count": 0,
                         "max_iterations": max_iterations, "max_inquiries": max_inquiries}
                state['advice_profile']=advice_profile
                if link_truth or evidence_aware:state['structured_interactions']=True
                if evidence_aware:state['association_uncertainty']=True
                if architecture_dataset:
                    state['assessment_context'] = dict(prepared['email']['structured_data']['assessment_context'])
                    state['require_complete_evidence']=True
                result = models[name].invoke(state, config={"recursion_limit": max(32,max_iterations+4)})
                row["result"] = result
                if binding:
                    try:row['ip_property']['prediction']=property_prediction(result,row['ip_property']['request'])
                    except ValueError as exc:
                        row['errors'].append(sanitize_error(f'ip_property: {exc}'))
                        row['error_details'].append({'scope':'ip_property',**exception_details(exc)})
                for field, decision in (("detected", parse_detection_decision),
                                        ("final_detected", parse_final_decision),
                                        ("correlated", parse_correlation_decision)):
                    try:
                        row[field] = decision(result)
                    except ValueError as exc:
                        row["errors"].append(sanitize_error(f"{field}: {exc}"))
                        row["error_details"].append({"scope": field, **exception_details(exc)})
                row["domain_verdicts"] = {d: result[d + "_reports"][-1]["finding"]["verdict"]
                                          for d in inputs if result.get(d + "_reports")}
            except Exception as exc:
                row["errors"].append(sanitize_error(f"{type(exc).__name__}: {exc}"))
                row["error_details"].append({"scope": "execution", **exception_details(exc)})
            finally:
                audit_sink.reset(token)
                start_sink.reset(start_token)
                transport_sink.reset(transport_token)
                advice_sink.reset(advice_token)
            row["latency_seconds"] = time.perf_counter() - started
            logging_after_graph=recorder.logging_seconds
            if architecture_dataset:
                from tools.evidence_policy import check_requests
                row['evidence_access']=check_requests(row['calls'],prepared)
                if isinstance(row.get('result'),dict):row['result']['evidence_access']=row['evidence_access']
                if row['evidence_access']['passed'] is False:
                    row.update(detected=None,final_detected=None,correlated=None,domain_verdicts={})
                    row['errors'].append('Frozen source access check failed; predictions receive no correctness credit.')
            row["token_usage"] = {}
            for call in row["calls"]:
                row["token_usage"] = aggregate_token_usage(row["token_usage"], call.get("token_usage"))
            if revision_control:
                from tools.revision_control import diagnostics
                row['revision_control'] = diagnostics(row)
            from tools.backend_metrics import trace as backend_trace
            row['backend_provenance']=backend_trace(row,declared_routing)
            from tools.output_quality import trace as quality_trace
            row['output_quality']=quality_trace(row,name)
            from tools.resource_usage import trace as usage_trace
            row['resource_usage']=usage_trace(row,runtime_configuration()['provider'])
            from tools.completion_metrics import classify as completion_classification
            row['completion_stratum']=completion_classification(row)
            results[name].append(row)
            # Save immediately, including failures, prompts, responses and partial costs.
            if execution:row['attempt_state']='completed'
            recorder.finish()
            from tools.runtime_timing import attempt as capture_timing
            row['runtime_timing']=capture_timing(row,recorder,attempt_started,started,row['latency_seconds'],logging_before_graph,logging_after_graph)
            timing_session['new_attempts']+=1
            timing_session['new_attempt_wall_seconds']+=row['runtime_timing']['attempt_wall_seconds']
            recorder.checkpoint()
            if execution:ledger.finish(unit,run_dir/name/(str(index).zfill(4)+'.json'))
            print(f"{name} {identifier}: detected={row['detected']}, final={row['final_detected']}, correlated={row['correlated']}; errors={row['errors']}")
    timing_session['case_loop_seconds']=time.perf_counter()-case_loop_started
    timing_session['case_loop_other_overhead_seconds']=timing_session['case_loop_seconds']-timing_session['shared_preparation_seconds']-timing_session['new_attempt_wall_seconds']-timing_session['resume_check_seconds']
    summary_started=time.perf_counter()
    summaries = {}
    for name, rows in results.items():
        from tools.decision_metrics import binary_score, VERSION as METRIC_POLICY
        summary = {"protocol": "paper_workflows_v3", "architecture": name, "run_id": run_id,
                   'evaluation_identity':run_identity,
                   "dataset_hash": digest(scenarios), "tool_signature": signature,
                   "snapshot_file": str(snapshots.resolve()),
                   "provider": os.getenv("LLM_PROVIDER", "openrouter"),
                   "model": os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile") if os.getenv("LLM_PROVIDER") == "groq" else os.getenv("OPENROUTER_MODEL", "meta-llama/llama-3.3-70b-instruct"),
                   "detection": metric(rows, "detected", "ground_truth_malicious"),
                   "final_classification": metric(rows, "final_detected", "ground_truth_malicious"),
                   "correlation": metric(rows, "correlated", "ground_truth_correlated"),
                   "total_tokens_including_failures": sum(r["token_usage"].get("total_tokens", 0) for r in rows),
                   "mean_latency_all_attempts": None}
        from tools.runtime_timing import summarize as timing_summary
        summary['runtime_timing']=timing_summary(rows)
        from tools.completion_metrics import summarize as completion_summary
        summary['completion_strata']=completion_summary(rows)
        summary['mean_latency_all_attempts']=summary['runtime_timing']['legacy_graph_and_decisions_seconds']['mean_seconds']
        summary['legacy_latency_scope']='Known graph-and-decision durations only, excluding shared preparation, per-arm verification and final exports. Missing durations are unknown; use runtime_timing coverage and runtime_timing.json for the complete session boundary.'
        summary['metric_policy']={'version':METRIC_POLICY,'primary':'primary_metrics: all planned attempts with known binary truth',
            'research_estimand':'architecture_comparison.json: family-weighted binding class-balanced cyclic-minus-baseline_revise effect; other capability strata remain separate.',
            'aggregate_scope':'primary_metrics are case-weighted all-attempt descriptive denominators, not deployment-prevalence accuracy.',
            'legacy_conditional_endpoint_keys':['detection','final_classification','correlation'],
            'conditional_scope':'Legacy keys and common-success paired tables exclude missing answers. Use primary_metrics and architecture_comparison for the all-attempt comparison.'}
        summary['primary_metrics']={label:binary_score(rows,field,truth) for label,field,truth in (
            ('detection','detected','ground_truth_malicious'),('final_classification','final_detected','ground_truth_malicious'),
            ('correlation','correlated','ground_truth_correlated'))}
        from tools.investigation_budget import summarize as budget_summary
        summary['investigation_budget']={'policy':investigation_budget,'completion':budget_summary(rows)}
        from tools.evidence_policy import summarize as evidence_summary
        summary['evidence_access']=evidence_summary(rows)
        from tools.advice_stress import summarize as advice_summary
        summary['advice_stress']={'policy':advice_experiment,'trace':advice_summary(rows)}
        if advice_profile!='none':
            summary['study_role']='supporting_advice_stress'
            summary['metric_policy']['research_estimand']='Supporting controlled advice-stress outcomes, not default C02 results.'
        from tools.communication_protocol import DEFINITION,trace_summary
        traces=[trace_summary(r) for r in rows]
        summary['communication_protocol']={'definition':DEFINITION,'planned_cases':len(rows),
            'trace_checks_passed':sum(t['passed'] for t in traces),
            'inquiries':sum(t['inquiries'] for t in traces),
            'scope':'Source occurrence/protocol integrity checks, not accuracy of source-wide model findings or evidence of autonomous acquisition.'}
        if architecture_dataset:
            from tools.architecture_metrics import stratified_metrics
            from tools.ontology_metrics import controlled_metrics
            from state.security_outcomes import outcome_metrics
            summary.update(protocol=controlled_protocol, split=split, snapshot_file=None,
                           families=len({s['family_id'] for s in scenarios}),
                           by_capability=stratified_metrics(rows),
                           endpoint_ontology={'version':'evidence_targets_v1', 'metrics':controlled_metrics(rows),
                               'adapter':'Explicit revised annotations' if controlled_protocol != 'architecture_v1' else 'Complete simulated schema-6 compatibility; legacy missing predictions receive no uncertainty credit.'},
                           security_outcomes=outcome_metrics(rows),
                           input_policy='Frozen synthetic source observations; no live tools or retrieval.')
            if uncertainty:
                from tools.uncertainty_metrics import association_metrics
                summary['association_uncertainty']=association_metrics(rows)
            if native:
                from tools.generalization_metrics import group_metrics
                summary['generalization']=group_metrics(rows)
        summary['reference_baselines'] = {'availability':'scored' if reference_summary else 'unsupported_protocol',
            'summary_file':'../references/summary.json' if reference_summary else None,
            'dataset_hash':reference_summary['dataset_hash'] if reference_summary else None,
            'selected_ids_sha256':reference_summary['selected_ids_sha256'] if reference_summary else None}
        if link_truth:
            from tools.link_evaluation import score_links
            summary['interaction_scoring']={'truth_sha256':hashlib.sha256(Path(link_truth_path).read_bytes()).hexdigest(),
                'source_dataset_sha256':link_truth['dataset_sha256'],'metrics':score_links(rows,link_truth,[s['scenario_id'] for s in scenarios]),
                'output_contract':run_identity['output_contract']}
        if presentation:
            from tools.presentation_metrics import summarize as presentation_summary
            summary['presentation']=presentation_summary(rows,scenarios,link_truth)
            summary['primary_metrics_scope']='Per-view descriptive all-attempt denominators; the supporting primary endpoint is presentation.primary_binding_joint_all_views, not pooled derivative accuracy.'
        if revision_control:
            summary['revision_control'] = {'policy': POLICY,
                'arm_role': 'original_baseline' if name == 'baseline' else 'source_local_review' if name == 'baseline_revise' else 'peer_informed_review',
                'unknown_usage_attempts': sum(r['revision_control']['unknown_usage_attempts'] for r in rows),
                'repair_attempts': sum(r['revision_control']['repair_attempts'] for r in rows),
                'physical_compute_equal': False}
        summary["specialists"] = {}
        summary['ground_truth_coverage']={key:{'known':sum(isinstance(r[key],bool) for r in rows),
            'unlabeled':sum(not isinstance(r[key],bool) for r in rows)} for key in ('ground_truth_malicious','ground_truth_correlated')}
        property_rows=[r['ip_property'] for r in rows if 'ip_property' in r]
        if property_rows:
            reference_rows=[{**r,'prediction':r['reference']['result']} for r in property_rows]
            summary['ip_properties']={'metrics':property_metrics(property_rows),'deterministic_reference_metrics':property_metrics(reference_rows),
                'independent_image_families':len({r['split_group'] for r in property_rows}),
                'by_sample_kind':{kind:property_metrics([r for r in property_rows if r['sample_kind']==kind]) for kind in sorted({r['sample_kind'] for r in property_rows})},
                'by_split':{split:property_metrics([r for r in property_rows if r['split']==split]) for split in sorted({r['split'] for r in property_rows})}}
            (output/run_id/name/'ip_property_metrics.json').write_text(json.dumps(summary['ip_properties'],indent=2),encoding='utf-8')
        for domain in ("email", "log", "ip"):
            domain_rows = []
            for row in rows:
                if domain not in row["domain_ground_truth"]:
                    continue
                verdict = row.get("domain_verdicts", {}).get(domain, "unknown")
                domain_rows.append({"truth": row["domain_ground_truth"][domain],
                                    "prediction": None if verdict == "unknown" else verdict == "malicious"})
            summary["specialists"][domain] = metric(domain_rows, "prediction", "truth")
        summary["prompt_hash"] = hashlib.sha256(Path("tools/prompts.py").read_bytes()).hexdigest()
        summary['prompt_hash_scope']='Legacy tools/prompts.py file only; composed_prompt_hash covers the shared interface/target and schema sources.'
        from tools.runtime_provenance import fingerprint
        summary.update(fingerprint())
        from tools.request_policy import limits, routing_preferences
        summary["token_policy"] = limits()
        summary["provider_routing"] = routing_preferences(summary["model"]) if summary["provider"] == "openrouter" else None
        from tools.backend_metrics import summarize as backend_summary
        summary['backend_provenance']=backend_summary(rows,summary['provider_routing'])
        from tools.output_quality import summarize as quality_summary
        summary['output_quality']=quality_summary(rows,name)
        from tools.resource_usage import summarize as usage_summary
        summary['resource_usage']=usage_summary(rows,summary['provider'])
        summary['legacy_token_total_scope']='total_tokens_including_failures is a known-only logical-response sum; not complete physical usage. See resource_usage coverage and wire counts.'
        summary["source_coverage"] = {d: {status: sum(r.get("source_status", {}).get(d) == status for r in rows)
                                            for status in ("complete", "partial", "unavailable")}
                                      for d in ("email", "log", "ip")}
        from collections import Counter
        summary["diagnostics"] = {
            "call_statuses": dict(Counter(c.get("status", "unknown") for r in rows for c in r["calls"])),
            "http_statuses": dict(Counter(str(e["status_code"]) for r in rows for e in r["http_events"] if e["event"] == "http_response")),
            "possible_truncations": sum(bool(c.get("possible_truncation")) for r in rows for c in r["calls"]),
            "http_requests": sum(e["event"] == "http_request" for r in rows for e in r["http_events"]),
            "json_objects_extracted_without_retry": sum(c.get("validation", {}).get("parse_mode") == "extracted_object" for r in rows for c in r["calls"]),
        }
        path = output / run_id / name / "summary.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        with path.with_suffix(".csv").open("w", newline="", encoding="utf-8") as stream:
            identity_columns=['run_id','architecture','suite','protocol','component_id','data_schema_version','dataset_path','split','source_file_sha256','selected_records_sha256','output_contract','max_iterations','max_inquiries','metric_basis']
            csv_identity={k:run_identity.get(k) for k in identity_columns if k not in ('architecture','metric_basis')}
            csv_identity.update(architecture=name,metric_basis='all planned attempts with known binary truth; unanswered receive no correctness credit')
            csv_identity.update(max_iterations=max_iterations,max_inquiries=max_inquiries)
            writer = csv.DictWriter(stream, fieldnames=identity_columns+['metric','attempted','known_truth','unknown_truth','answered','unanswered','positive_truth','negative_truth','accuracy_all_attempts_percent','balanced_accuracy_all_attempts_percent','accuracy_answered_only_percent','coverage_percent','false_positive_rate_all_known_negatives_percent','unanswered_negative_truth'],extrasaction='ignore')
            writer.writeheader()
            for field in ("detection", "final_classification", "correlation"):
                writer.writerow({**csv_identity,"metric": field, **summary['primary_metrics'][field]})
        summaries[name] = summary
        print(json.dumps(summary, indent=2))
        print(f"Full diagnostics: {path.parent.resolve()}")
    if 'baseline' in results and 'cyclic' in results:
        paired = {'denominator_policy':'Legacy common-success conditional binary sensitivity tables; not primary all-attempt or operational-state scores.'}
        for field, truth in (("detected", "ground_truth_malicious"), ("final_detected", "ground_truth_malicious"), ("correlated", "ground_truth_correlated")):
            common = {r["scenario_id"] for r in results["baseline"] if r[field] is not None and isinstance(r[truth],bool)} & {r["scenario_id"] for r in results["cyclic"] if r[field] is not None and isinstance(r[truth],bool)}
            paired[field] = {name: metric([r for r in results[name] if r["scenario_id"] in common], field, truth) for name in ('baseline', 'cyclic')}
        if revision_control:
            paired['revision_control'] = {}
            for field, truth in (("detected", "ground_truth_malicious"), ("final_detected", "ground_truth_malicious"), ("correlated", "ground_truth_correlated")):
                common = set.intersection(*[{r['scenario_id'] for r in results[name] if r[field] is not None and isinstance(r[truth], bool)} for name in ('baseline_revise','cyclic')])
                paired['revision_control'][field] = {name: metric([r for r in results[name] if r['scenario_id'] in common], field, truth) for name in ('baseline_revise','cyclic')}
        if bindings:
            common={r['scenario_id'] for r in results['baseline'] if r.get('ip_property',{}).get('prediction') is not None} & {r['scenario_id'] for r in results['cyclic'] if r.get('ip_property',{}).get('prediction') is not None}
            paired['ip_properties']={'common_scored_scenarios':len(common),'metrics':{name:property_metrics([r['ip_property'] for r in results[name] if r['scenario_id'] in common]) for name in ('baseline','cyclic')}}
            if revision_control:
                common={r['scenario_id'] for r in results['baseline_revise'] if r.get('ip_property',{}).get('prediction') is not None} & {r['scenario_id'] for r in results['cyclic'] if r.get('ip_property',{}).get('prediction') is not None}
                paired['revision_control']['ip_properties']={'common_scored_scenarios':len(common),'metrics':{name:property_metrics([r['ip_property'] for r in results[name] if r['scenario_id'] in common]) for name in ('baseline_revise','cyclic')}}
        (output / run_id / "paired_summary.json").write_text(json.dumps(paired, indent=2), encoding="utf-8")
        if presentation:
            from tools.presentation_metrics import comparison as presentation_comparison
            comparison=presentation_comparison(results,scenarios,comparator='baseline_revise' if revision_control else 'baseline')
            (output/run_id/'presentation_comparison.json').write_text(json.dumps(comparison,indent=2),encoding='utf-8')
        elif architecture_dataset and not uncertainty:
            from tools.architecture_metrics import architecture_comparison
            comparison = architecture_comparison(results, comparator='baseline_revise' if revision_control else 'baseline', protocol=controlled_protocol)
            if revision_control:
                comparison['original_baseline_comparison'] = architecture_comparison(results,protocol=controlled_protocol)
                comparison['revision_control_checks_file'] = 'revision_control_checks.json'
            if native:
                comparison['study_role']='supporting_exploratory_generalization'
                comparison['endpoint_priority_scope']='Local to this supporting component; not the C02 primary hypothesis.'
                comparison['scope']='Separate finite synthetic mechanism or renderer cohort; no pooling with C02/C09 or unseen real-attack generalization.'
            (output / run_id / 'architecture_comparison.json').write_text(json.dumps(comparison, indent=2), encoding='utf-8')
        elif uncertainty:
            from tools.uncertainty_metrics import comparison as uncertainty_comparison
            comparison=uncertainty_comparison(results,comparator='baseline_revise' if revision_control else 'baseline')
            (output/run_id/'uncertainty_comparison.json').write_text(json.dumps(comparison,indent=2),encoding='utf-8')
    from tools.backend_metrics import comparison as backend_comparison
    from tools.completion_metrics import comparison as completion_comparison
    completion_report=completion_comparison(results);completion_report['evaluation_identity']=run_identity
    (run_dir/'completion_comparison.json').write_text(json.dumps(completion_report,indent=2),encoding='utf-8')
    backend_report=backend_comparison(results,declared_routing)
    backend_report['evaluation_identity']=run_identity
    (output/run_id/'backend_comparison.json').write_text(json.dumps(backend_report,indent=2),encoding='utf-8')
    from tools.output_quality import comparison as quality_comparison
    quality_report=quality_comparison(results)
    quality_report['evaluation_identity']=run_identity
    (output/run_id/'output_quality_comparison.json').write_text(json.dumps(quality_report,indent=2),encoding='utf-8')
    from tools.resource_usage import comparison as usage_comparison
    usage_report=usage_comparison(results,runtime_configuration()['provider'])
    usage_report['evaluation_identity']=run_identity
    (output/run_id/'resource_usage_comparison.json').write_text(json.dumps(usage_report,indent=2),encoding='utf-8')
    if revision_control:
        from tools.revision_control import comparison_checks
        checks = comparison_checks(results)
        (output/run_id/'revision_control_checks.json').write_text(json.dumps(checks, indent=2), encoding='utf-8')
    if reference_results is not None:
        from tools.reference_baselines import agent_comparisons
        comparison = {'protocol':reference_summary['protocol'],'reference_summary':'references/summary.json',
                      'comparisons':agent_comparisons(results,reference_results)}
        (output/run_id/'reference_comparison.json').write_text(json.dumps(comparison,indent=2),encoding='utf-8')
    from tools.runtime_timing import comparison as timing_comparison
    runtime_report=timing_comparison(results);runtime_report['evaluation_identity']=run_identity
    (run_dir/'runtime_timing_comparison.json').write_text(json.dumps(runtime_report,indent=2),encoding='utf-8')
    timing_session['detector_summary_comparison_export_seconds']=time.perf_counter()-summary_started
    timing_session['detector_wall_before_judge_seconds']=time.perf_counter()-evaluation_started
    timing_session['judge_requested']=bool(judge_enabled)
    save_runtime('detector_complete_judge_pending' if judge_enabled else 'detector_complete')
    judge_started=time.perf_counter()
    if judge_enabled:
        # Both architectures and their original metrics have already finished.
        # Judge costs, requests and artifacts are isolated from detector rows.
        from judge.runner import judge_saved_run
        try:judge_saved_run(output / run_id,config=judge_config)
        except BaseException:
            timing_session['judge_observed_seconds']=time.perf_counter()-judge_started
            save_runtime('judge_interrupted_or_failed')
            raise
    timing_session['judge_observed_seconds']=time.perf_counter()-judge_started if judge_enabled else None
    if advice_profile!='none':
        for filename in ('architecture_comparison.json','presentation_comparison.json','uncertainty_comparison.json','paired_summary.json','revision_control_checks.json','reference_comparison.json','backend_comparison.json','output_quality_comparison.json','resource_usage_comparison.json','runtime_timing_comparison.json','completion_comparison.json'):
            path=run_dir/filename
            if path.exists():
                value=json.loads(path.read_text(encoding='utf-8'))
                value.update(study_role='supporting_advice_stress',advice_stress=advice_experiment)
                path.write_text(json.dumps(value,indent=2),encoding='utf-8')
    save_runtime('evaluation_complete')
    return summaries


def evaluation_cli(architectures):
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset",default=None)
    parser.add_argument("--snapshots",default="reports/evaluation_tool_snapshots_v3.json")
    parser.add_argument("--output-dir",default="reports")
    parser.add_argument("--judge",action="store_true",help="Run the separately configured judge after detector evaluation")
    parser.add_argument('--dry-run',action='store_true',help='Validate scenario/IP bindings without tools, model calls or judging')
    parser.add_argument('--split', choices=('development', 'validation', 'test'),
                        help='Controlled benchmark split; defaults to development')
    parser.add_argument('--revision-control', action='store_true',
                        help='Compare original baseline, source-local revisions and peer-informed revisions')
    parser.add_argument('--references-only',action='store_true',
                        help='Score only public-observation references on frozen controlled data; no models or live tools')
    parser.add_argument('--link-truth',help='Versioned exact-interaction sidecar; enables the same grounded output contract in every arm')
    parser.add_argument('--suite',choices=('controlled','legacy'),help='Defaults to the current controlled component; legacy selects the retained integration reproduction')
    parser.add_argument('--legacy-output',action='store_true',help='Explicit case-level-only Incident output, without the current interaction annotation profile')
    parser.add_argument('--max-iterations',type=int,default=12,help='Common specialist graph-step ceiling; zero deliberately tests no-analysis behavior')
    parser.add_argument('--max-inquiries',type=int,default=DEFAULT_MAX_INQUIRIES,help='Common ceiling on scripted peer inquiry identities')
    from tools.advice_stress import PROFILES
    parser.add_argument('--advice-profile',choices=PROFILES,default='none',help='Opt-in controlled advice perturbation; supporting stress results only')
    args = parser.parse_args()
    if args.revision_control:
        if tuple(architectures) != ('baseline','cyclic'):
            parser.error('--revision-control is available through evaluate_comparison.py')
        from tools.revision_control import ARMS
        architectures = ARMS
    dataset=args.dataset
    try:
        return run_evaluation(architectures,dataset,args.output_dir,args.snapshots,judge_enabled=args.judge,dry_run=args.dry_run,split=args.split,revision_control=args.revision_control,references_only=args.references_only,link_truth_path=args.link_truth,suite=args.suite,legacy_output=args.legacy_output,max_iterations=args.max_iterations,max_inquiries=args.max_inquiries,advice_profile=args.advice_profile)
    except (ValueError,KeyError,FileNotFoundError) as exc:
        raise SystemExit(f"Evaluation preflight failed: {exc}")
