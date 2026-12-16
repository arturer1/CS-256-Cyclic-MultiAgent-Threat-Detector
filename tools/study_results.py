"""Read frozen outputs without modifying ledgers, checkpoints or predictions."""
import copy
import json
from collections import Counter
from pathlib import Path
from tools.study import ROOT,sha,validate_lock


def read_study(plan_path,output):
    plan=validate_lock(plan_path);root=Path(output).resolve();ledger_path=root/'attempts.json'
    raw=ledger_path.read_bytes();ledger=json.loads(raw)
    if ledger.get('version')!='planned_attempts_v1' or ledger.get('lock_sha256')!=plan['lock_sha256']:raise ValueError('Ledger belongs to a different study')
    all_cases=json.loads((ROOT/plan['dataset']).read_text(encoding='utf-8'));index={c['scenario_id']:c for c in all_cases}
    cases=[index[sid] for sid in plan['case_ids']]
    expected={(r,c['scenario_id'],a) for r in range(1,plan['repetitions']+1) for c in cases for a in plan['arms']}
    units=ledger.get('attempts',[]);keys=[(u.get('repetition'),u.get('scenario_id'),u.get('arm')) for u in units]
    if len(keys)!=len(set(keys)) or set(keys)!=expected:raise ValueError('Ledger has missing, duplicate or foreign planned units')
    rows={r:{a:[] for a in plan['arms']} for r in range(1,plan['repetitions']+1)};states=Counter();used=set();fixtures=0
    from tools.benchmark import digest
    for r in rows:
        identity_path=root/('repetition_'+str(r).zfill(3))/'evaluation_identity.json'
        identity=json.loads(identity_path.read_text()) if identity_path.exists() else None
        if identity:
            selected=[index[x['scenario_id']] for x in plan['schedule'][str(r)]]
            required={'study_lock_sha256':plan['lock_sha256'],'repetition':r,'architectures':plan['arms'],
                'source_file_sha256':plan['dataset_files'][plan['dataset']],'selected_records_sha256':digest(selected),
                'selected_ids_sha256':digest(sorted(plan['case_ids'])),'execution_mode':'agents'}
            required.update({k:plan['preflight_identity'][k] for k in ('protocol','comparison_profile','output_contract')})
            if any(identity.get(k)!=v for k,v in required.items()):raise ValueError('Repetition identity differs from frozen selection/protocol')
        for u in [u for u in units if u['repetition']==r]:
            state=u.get('state');states[state]+=1
            if state not in ('planned','running','completed','interrupted'):raise ValueError('Unknown ledger execution state')
            terminal=state in ('completed','interrupted');case=index[u['scenario_id']]
            row={}
            if u.get('row_path'):
                path=Path(u['row_path']).resolve()
                position=next(i for i,c in enumerate(plan['schedule'][str(r)]) if c['scenario_id']==u['scenario_id'])
                expected_path=root/('repetition_'+str(r).zfill(3))/u['arm']/(str(position).zfill(4)+'.json')
                if path!=expected_path:raise ValueError('Row path does not match scheduled repetition/arm/case')
                used.add(path)
                if terminal and (not path.exists() or sha(path)!=u.get('row_sha256')):raise ValueError('Terminal row missing or changed')
                if path.exists():row=json.loads(path.read_text(encoding='utf-8'))
            elif terminal:raise ValueError('Terminal unit has no saved row')
            if row:
                if (row.get('evaluation_identity') is not None and row.get('evaluation_identity')!=identity) or row.get('study_lock_sha256')!=plan['lock_sha256'] or row.get('scenario_id')!=u['scenario_id'] or row.get('repetition')!=r:
                    raise ValueError('Saved row has foreign identity or repetition')
                if state=='completed' and (identity is None or row.get('evaluation_identity') is None):raise ValueError('Completed row is missing experiment identity')
                if terminal and row.get('attempt_state')!=state:raise ValueError('Terminal row/ledger state differs')
            for field in ('ground_truth_malicious','ground_truth_correlated','evaluation_labels'):
                if field in row and (type(row[field]) is not type(case[field]) or row[field]!=case[field]):raise ValueError('Saved private truth differs from frozen case')
                row[field]=copy.deepcopy(case[field])
            annotation=row.setdefault('dataset_annotations',{})
            for field in ('family_id','scenario_type','split','variant','presentation','generalization_groups'):
                if field in case:
                    if field in annotation and annotation[field]!=case[field]:raise ValueError('Saved lineage/stratum differs from frozen case')
                    annotation[field]=copy.deepcopy(case[field])
            row['scenario_id']=u['scenario_id'];row['repetition']=r
            row['analysis_execution']={k:u.get(k) for k in ('state','started_at','ended_at')}
            if not terminal or state=='interrupted':
                row.update(detected=None,final_detected=None,correlated=None,attempt_state='interrupted')
                row.pop('result',None);row['usage_may_be_unknown']=True
                row.setdefault('errors',[]).append('Unfinished/interrupted planned unit; no correctness credit.')
            fixtures+=bool(row.get('offline_fixture'))
            rows[r][u['arm']].append(row)
    for path in root.glob('repetition_*/*/*.json'):
        if path.stem.isdecimal() and path.resolve() not in used:raise ValueError('Untracked numeric scenario artifact')
    if ledger_path.read_bytes()!=raw:raise ValueError('Ledger changed during analysis; retry after execution stops')
    validate_lock(plan_path)
    return plan,cases,rows,{'planned_units':len(expected),'ledger_state_counts':dict(states),
        'all_planned_units_terminal':all(u['state'] in ('completed','interrupted') for u in units),
        'offline_fixture_rows':fixtures,'ledger_sha256':sha(ledger_path),
        'scope':'Read-only snapshot; pending/running/interrupted units retained without predictions. Private truth/lineage comes only from frozen sources. No checkpoints or ledger states changed.'}
