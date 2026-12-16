"""Run the same graphs on frozen IP inputs; score configuration properties only."""
import copy
import csv
import hashlib
import json
import os
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from state.ip_properties import PROPERTY_ID, PropertyAssessment, PROPERTY_INSTRUCTIONS, scope_key, validate_property_output
from tools.ip_property_reference import reference_assessment
from tools.audit import audit_sink, start_sink, transport_sink, exception_details, sanitize_error
from tools.ip_property_dataset import load_dataset, DEFAULT_DATASET, PROTOCOL
from tools.reporting import ScenarioRecorder, write_json
from tools.token_tracker import aggregate_token_usage
from tools.workflow import build_investigation_graph

CLASSES=('allowed','denied','unknown')


def property_prediction(result, request):
    reports=result.get('ip_reports',[])
    if not reports:raise ValueError('Missing IP property report')
    assessments=[PropertyAssessment.model_validate(a) for a in reports[-1].get('property_assessments',[])]
    if len(assessments)!=1 or scope_key(assessments[0])!=scope_key(request):
        raise ValueError('Missing or duplicate property assessment')
    from types import SimpleNamespace
    validate_property_output(SimpleNamespace(property_assessments=assessments),[request],reports[-1].get('evidence',[]))
    return assessments[0].result


def property_metrics(rows):
    complete=[r for r in rows if r.get('prediction') in CLASSES]
    confusion={truth:{prediction:0 for prediction in CLASSES} for truth in CLASSES}
    for row in complete:confusion[row['expected_result']][row['prediction']]+=1
    correct=sum(r['prediction']==r['expected_result'] for r in complete)
    known=[r for r in rows if r['expected_result']!='unknown']
    definitive=[r for r in known if r.get('prediction') in ('allowed','denied')]
    missing=[r for r in rows if r['expected_result']=='unknown']
    percent=lambda n,d:100*n/d if d else None
    per_class={truth:{'attempted':sum(r['expected_result']==truth for r in rows),
                      'scored':sum(r['expected_result']==truth for r in complete),
                      'correct':confusion[truth][truth]} for truth in CLASSES}
    balanced=[percent(c['correct'],c['attempted']) for c in per_class.values() if c['attempted']]
    return {'attempted':len(rows),'scored':len(complete),'failed_or_unscorable':len(rows)-len(complete),
            'coverage_percent':percent(len(complete),len(rows)),
            'three_way_accuracy_percent':percent(correct,len(complete)),
            'correct_fraction_all_attempts_percent':percent(correct,len(rows)),
            'confusion_matrix':confusion,
            'per_expected_class':per_class,
            'balanced_correct_fraction_all_attempts_percent':sum(balanced)/len(balanced) if balanced else None,
            'always_unknown_correct_fraction_all_attempts_percent':percent(len(missing),len(rows)),
            'known_property_cases':len(known),
            'unknown_predictions_on_known_cases':sum(r.get('prediction')=='unknown' for r in known),
            'definitive_coverage_known_percent':percent(len(definitive),len(known)),
            'accuracy_when_definitive_on_known_percent':percent(sum(r['prediction']==r['expected_result'] for r in definitive),len(definitive)),
            'expected_unknown_cases':len(missing),
            'correct_unknown_predictions':sum(r.get('prediction')=='unknown' for r in missing),
            'unsupported_definite_predictions_on_missing_evidence':sum(r.get('prediction') in ('allowed','denied') for r in missing)}


def run_property_evaluation(dataset_path=DEFAULT_DATASET,output_dir='reports/ip_properties',
                            architectures=('baseline','cyclic'),dry_run=False,split=None,reference_only=False):
    evaluation_started=time.perf_counter()
    load_dotenv()
    dataset,inputs=load_dataset(dataset_path) # Verify every artifact before graph/model creation.
    if not architectures or len(set(architectures))!=len(architectures) or any(a not in ('baseline','cyclic') for a in architectures):
        raise ValueError('Choose distinct baseline/cyclic architectures')
    cases=[c for c in dataset['cases'] if split is None or c['split']==split]
    if not cases:raise ValueError('No cases in the requested split')
    preview={'protocol':PROTOCOL,'dataset_path':str(Path(dataset_path).resolve()),
             'dataset_sha256':hashlib.sha256(Path(dataset_path).read_bytes()).hexdigest(),
             'cases':len(cases),'expected_results':dict(Counter(c['expected_result'] for c in cases)),
             'image_families':len({c['split_group'] for c in cases}),
             'splits':dict(Counter(c['split'] for c in cases)), 'architectures':list(architectures),
             'communication_opportunities':False,'dry_run':dry_run,
             'limitations':dataset['limitations']}
    preview['sample_kinds']=dict(Counter(c['sample_kind'] for c in cases))
    preview['measured_cases']=sum(not c['is_derived'] for c in cases)
    preview['derived_cases']=sum(c['is_derived'] for c in cases)
    if dry_run:return preview
    reference_rows=[]
    for case in cases:
        payload=inputs[case['case_id']]
        assessment=reference_assessment(payload['structured_data']['property_requests'][0],payload['evidence'])
        reference_rows.append({'scenario_id':case['case_id'],'expected_result':case['expected_result'],
                               'prediction':assessment['result'],'assessment':assessment})
    reference={'method':'scoped_ftp_protocol_rules_v1','uses_model':False,
               'property_metrics':property_metrics(reference_rows),'cases':reference_rows}
    run_id=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'_'+uuid.uuid4().hex[:8]
    directory=Path(output_dir)/run_id;directory.mkdir(parents=True,exist_ok=False)
    write_json(directory/'deterministic_reference.json',reference)
    if reference_only:
        write_json(directory/'run.json',{**preview,'run_id':run_id,'reference_only':True})
        return reference
    from tools.request_policy import limits, routing_preferences
    from tools.prompts import instructions
    provider=os.getenv('LLM_PROVIDER','openrouter').lower()
    model=os.getenv('GROQ_MODEL','llama-3.3-70b-versatile') if provider=='groq' else os.getenv('OPENROUTER_MODEL','meta-llama/llama-3.3-70b-instruct')
    config={**preview,'run_id':run_id,'model':model,'provider':provider,'token_policy':limits(),
            'routing':routing_preferences(model) if provider=='openrouter' else None,
            'prompt_sha256':hashlib.sha256((instructions('ip')+'\n'+PROPERTY_INSTRUCTIONS).encode()).hexdigest(),
            'code_hashes':{name:hashlib.sha256(Path(name).read_bytes()).hexdigest() for name in
                ('tools/ip_property_evaluation.py','tools/ip_property_dataset.py','tools/analysis_engine.py',
                 'state/ip_properties.py','tools/workflow.py','tools/structured_llm.py')}}
    write_json(directory/'run.json',config)
    graphs={a:build_investigation_graph(a=='cyclic') for a in architectures}
    rows={a:[] for a in architectures}
    for index,case in enumerate(cases):
        payload=inputs[case['case_id']]
        # Only source observations and a common property request enter the graph.
        state={'raw_inputs':{'ip':payload['target']},
               'prepared_inputs':{'ip':{'structured_data':payload['structured_data'],'evidence':payload['evidence']}},
               'inquiries':[],'swarm_trace':[],'iteration_count':0,'max_iterations':12}
        order=architectures if index%2==0 else tuple(reversed(architectures))
        for architecture in order:
            attempt_started=time.perf_counter()
            row={'scenario_id':case['case_id'],'property_id':PROPERTY_ID,'expected_result':case['expected_result'],
                 'sample_kind':case['sample_kind'],'split_group':case['split_group'],'split':case['split'],
                 'input_sha256':case['input_sha256'],'prediction':None,'errors':[],'error_details':[],
                 'calls':[],'http_events':[],'token_usage':{}}
            row['property_request']=payload['structured_data']['property_requests'][0]
            recorder=ScenarioRecorder(directory/architecture,index,row,timing_start=attempt_started)
            tokens=(audit_sink.set(recorder.complete),start_sink.set(recorder.start),transport_sink.set(recorder.transport))
            started=time.perf_counter()
            logging_before_graph=recorder.logging_seconds
            try:
                row['result']=graphs[architecture].invoke(copy.deepcopy(state),config={'recursion_limit':32})
                row['prediction']=property_prediction(row['result'],row['property_request'])
            except Exception as exc:
                row['errors'].append(sanitize_error(f'{type(exc).__name__}: {exc}'))
                row['error_details'].append(exception_details(exc))
            finally:
                audit_sink.reset(tokens[0]);start_sink.reset(tokens[1]);transport_sink.reset(tokens[2])
            row['latency_seconds']=time.perf_counter()-started
            logging_after_graph=recorder.logging_seconds
            for event in row['calls']:row['token_usage']=aggregate_token_usage(row['token_usage'],event.get('token_usage'))
            from tools.resource_usage import trace as usage_trace
            row['resource_usage']=usage_trace(row,provider)
            recorder.finish()
            from tools.runtime_timing import attempt as capture_timing
            row['runtime_timing']=capture_timing(row,recorder,attempt_started,started,row['latency_seconds'],logging_before_graph,logging_after_graph)
            row['runtime_timing']['processing_phase']='property_graph_and_decisions'
            recorder.checkpoint();rows[architecture].append(row)
            print(f"{architecture} {case['case_id']}: property={row['prediction']}, expected={row['expected_result']}",flush=True)
    summaries={}
    for architecture,items in rows.items():
        summary={'protocol':PROTOCOL,'run_id':run_id,'architecture':architecture,
                 'dataset_sha256':preview['dataset_sha256'],'model':model,'provider':provider,
                 'property_id':PROPERTY_ID,'property_metrics':property_metrics(items),
                 'deterministic_reference_metrics':reference['property_metrics'],
                 'correct_fraction_all_attempts_delta_from_reference_percent':
                    property_metrics(items)['correct_fraction_all_attempts_percent']-reference['property_metrics']['correct_fraction_all_attempts_percent'],
                 'by_sample_kind':{k:property_metrics([r for r in items if r['sample_kind']==k]) for k in sorted({r['sample_kind'] for r in items})},
                 'by_split':{s:property_metrics([r for r in items if r['split']==s]) for s in sorted({r['split'] for r in items})},
                 'independent_image_families':len({r['split_group'] for r in items}),
                 'total_tokens_including_failures':sum(r['token_usage'].get('total_tokens',0) for r in items),
                 'mean_latency_seconds':sum(r['latency_seconds'] for r in items)/len(items),
                 'call_statuses':dict(Counter(c.get('status') for r in items for c in r['calls'])),
                 'http_statuses':dict(Counter(str(e['status_code']) for r in items for e in r['http_events'] if e['event']=='http_response')),
                 'communication_opportunities':False,'limitations':dataset['limitations']}
        from tools.resource_usage import summarize as usage_summary
        summary['resource_usage']=usage_summary(items,provider)
        from tools.runtime_timing import summarize as timing_summary
        summary['runtime_timing']=timing_summary(items)
        summary['legacy_latency_scope']='Graph and property decisions only; runtime_timing includes setup/export boundaries, while the function timer includes shared validation and reports.'
        summary['legacy_token_total_scope']='Known-only logical response usage; completeness and wire/repair accounting are in resource_usage.'
        write_json(directory/architecture/'summary.json',summary)
        with (directory/architecture/'summary.csv').open('w',encoding='utf-8',newline='') as stream:
            writer=csv.DictWriter(stream,fieldnames=['expected','allowed','denied','unknown']);writer.writeheader()
            for truth,counts in summary['property_metrics']['confusion_matrix'].items():writer.writerow({'expected':truth,**counts})
        summaries[architecture]=summary
    common=set.intersection(*[{r['scenario_id'] for r in items if r['prediction'] in CLASSES} for items in rows.values()])
    paired={'common_scored_cases':len(common),'metrics':{a:property_metrics([r for r in items if r['scenario_id'] in common]) for a,items in rows.items()},
            'limitations':'IP-only inputs have no cross-domain peers; differences cannot demonstrate a cyclic-communication benefit.'}
    write_json(directory/'paired_summary.json',paired)
    from tools.runtime_timing import VERSION as TIMING_POLICY,comparison as timing_comparison
    write_json(directory/'runtime_timing_comparison.json',timing_comparison(rows))
    write_json(directory/'runtime_timing.json',{'version':TIMING_POLICY,'evaluation_function_observed_seconds':time.perf_counter()-evaluation_started,
        'client_orchestration_concurrency':1,'scope':'Property evaluation function through reports, excluding interpreter/import startup and this final timing write. Frozen/library preparation and references included; not live scan-to-response or concurrent throughput.'})
    print('Property evaluation artifacts:',directory.resolve(),flush=True)
    return summaries
