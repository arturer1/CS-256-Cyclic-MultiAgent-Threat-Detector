"""Report retained component roles/truth coverage without pooling their scores."""
import json
from collections import Counter
from pathlib import Path
from tools.study import ROOT,sha,atomic_json
from tools.evaluation_plan import load_plan_summary


def inventory(plan_path=ROOT/'docs/EVALUATION_PLAN.json'):
    plan=json.loads(Path(plan_path).read_text(encoding='utf-8'))
    load_plan_summary(plan_path)
    components=[]
    for item in plan['datasets']:
        record={k:item.get(k) for k in ('id','role','availability','path','population','ground_truth_policy')}
        record['claim_scope']='Only the declared role and endpoint policy; component scores cannot be pooled across distinct protocols/units.'
        construction=next((c for c in plan.get('generalization_policy',{}).get('source_candidates',[]) if c['dataset_id']==item['id']),None)
        if construction:
            record['construction_artifacts']=construction
            record['scored_component_integrated']=item['id'] in plan.get('generalization_policy',{}).get('candidate_dataset_ids',[])
        if item.get('path'):
            source=ROOT/item['path'];raw=json.loads(source.read_text(encoding='utf-8'))
            record['source_sha256']=sha(source)
            cases=raw if isinstance(raw,list) else raw.get('cases',[])
            record['cases']=len(cases)
            record['schema_versions']=dict(Counter(str(c.get('schema_version','unspecified')) for c in cases))
            record['splits']=dict(Counter(c.get('split','unspecified') for c in cases))
            record['groups']=len({c.get('family_id',c.get('split_group')) for c in cases if c.get('family_id',c.get('split_group'))})
            if cases and cases[0].get('schema_version')==13:
                record['presentation']={'base_parents':len({c['presentation']['parent_scenario_id'] for c in cases}),
                    'views':sorted({c['presentation']['view'] for c in cases}),'derivatives_are_independent':False,
                    'scope':'Original ancestral groups shared with the retained parent component; no pooling as new independent incidents.'}
            if isinstance(raw,list):
                record['truth_coverage']={k:{'positive':sum(c.get(k) is True for c in cases),
                    'negative':sum(c.get(k) is False for c in cases),
                    'unknown_or_absent':sum(not isinstance(c.get(k),bool) for c in cases)}
                    for k in ('ground_truth_malicious','ground_truth_correlated')}
                typed=[c['evaluation_labels'] for c in cases if 'evaluation_labels' in c]
                record['typed_operational_label_cases']=len(typed)
                record['observable_state_counts']={target:dict(Counter(label['endpoints'][target]['truth'] if label['endpoints'][target]['answerability']!='unanswerable' else 'insufficient_evidence' for label in typed)) for target in ('threat_activity','threat_association')} if typed else None
                record['provenance_kinds']=dict(Counter(c.get('provenance',{}).get('kind','unspecified') for c in cases))
                record['event_provenance_kinds']=dict(Counter(e.get('provenance',{}).get('kind','unspecified') for c in cases for e in c.get('events',[])))
                record['protocol']=','.join(sorted({str(c.get('schema_version','legacy')) for c in cases}))
            else:
                record.update(protocol=raw.get('protocol','unspecified'),property_id=raw.get('property_id'),
                    sample_kinds=dict(Counter(c.get('sample_kind','unspecified') for c in cases)),
                    is_derived_counts={'derived':sum(c.get('is_derived') is True for c in cases),'not_derived':sum(c.get('is_derived') is False for c in cases),'unspecified':sum(not isinstance(c.get('is_derived'),bool) for c in cases)},
                    truth_coverage={'property_result':dict(Counter(c.get('expected_result','unknown') for c in cases))},
                    whole_host_threat_labels='not supplied; property truth cannot substitute for host threat truth')
        components.append(record)
    return {'version':'suite_inventory_v1','plan_version':plan['plan_version'],'design_plan_sha256':sha(plan_path),
        'components':components,'pooled_score':None,'pooling_supported':False,
        'scope':'Inventory/denominator report only. Existing legacy limitations are retained, not repaired or hidden. No real model performance inferred.',
        'real_model_calls':0,'live_tool_calls':0}


def write_inventory(path):
    path=Path(path)
    if path.exists():raise ValueError('Inventory snapshots are immutable; choose a new output name')
    result=inventory();atomic_json(path,result)
    return result
