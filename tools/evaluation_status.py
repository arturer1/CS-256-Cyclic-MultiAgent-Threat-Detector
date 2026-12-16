"""Generate current facts; historical audit prose never becomes a live status."""
import hashlib
import json
from collections import Counter
from pathlib import Path

VERSION='evaluation_status_v2'
ACTIVE=('DS_CONTROLLED','DS_UNCERTAINTY','DS_MECHANISM','DS_RENDERER','DS_PRESENTATION','DS_CONFIGURATION')
PRIMARY_GATES={'E16','A06','E02','E08','E12'}


def assessment(issue):
    ident=issue['id'];state=issue['status']
    specific={
      'R03':'Public references are implemented; native public_join now covers all candidate events in the current grid. A deterministic ceiling is not proof of LLM/multi-agent necessity.',
      'D13':'The required email target gate is enforced in construction/checking/references; all stored labels and links revalidate unchanged. Unsupported native wording remains unknown.',
      'E17':'Canonical endpoint authority and common invalid/nonterminal eligibility are enforced. Valid semantic mistakes remain wrong answers; old scores are not rewritten.',
      'E18':'Source-tree and composed prompt/schema fingerprints cover active helpers; actual installed dependencies/configuration remain separately pinned by frozen studies.',
      'D01':'All six active components are constructed synthetic observations; external applicability remains excluded.',
      'D07':'English source grammars and representations are finite; no broad language/style generalization is established.',
      'IP01':'Native identity now varies aliases, ports and history; that is not varied empirical service/vulnerability evidence.',
      'IP04':'Shared gateways, translations, deep aliases, history and consistent repetition are covered. Real-world mapping reliability and all uncertainty/topology interactions are not established.',
      'IP06':'The separate property library remains development evidence, not a representative held-out host collection.',
      'A06':'Exact structured identities/canonical support and citation roles are measured; membership or role presence does not prove arbitrary text claims or alternative semantic proofs.',
      'E16':('User accepted a failure-inclusive workflow interpretation. Prior usability gates remain failed diagnostics; isolated reasoning-quality conclusions remain excluded.' if state=='accepted_scope_limit' else 'Repaired code has offline evidence; actual model confirmation under the current interface remains required.'),
      'E02':'Repeated-run analysis exists; actual repeated model variability remains unmeasured.',
      'E08':'Resampling/sensitivity tools exist; finite constructed groups do not establish population uncertainty or achieved precision.',
      'E12':'Counterbalanced scheduling and time/backend diagnostics exist; actual serving/order effects still need runs.',
      'L03':'Approval authenticity and source identities are stipulated simulation facts, not real sender authentication.',
      'L05':'No independent human reviewer is available. Separate executable checks support formal-policy conclusions only.',
      'D12':'Finite designed panels and dependent counterfactuals are accepted; they are not independent sampled incidents.'}
    if ident in specific:return specific[ident]
    if state=='resolved':return 'Closed within the recorded software/design scope. Historical descriptions and counts are not current measurements or universal validation.'
    if state=='accepted_scope_limit':return 'Accepted explicitly restricted scope; missing evidence is not a completed validation.'
    return 'Separate claim/evidence gate remains open. No new human, model, empirical collection or broader-claim evidence is supplied by offline repairs.'


def collect(root='.',register_override=None):
    root=Path(root).resolve();raw=(root/'docs/EVALUATION_PLAN.json').read_bytes();plan=json.loads(raw)
    reg=register_override if register_override is not None else json.loads((root/'docs/EVALUATION_ISSUES.json').read_text(encoding='utf-8'))
    components=[]
    for item in plan['datasets']:
        if item['id'] not in ACTIVE:continue
        path=(root/item['path']).resolve()
        if not path.is_relative_to(root):raise ValueError('Dataset status cannot follow external paths')
        data=path.read_bytes();actual=hashlib.sha256(data).hexdigest()
        if actual!=item['sha256']:raise ValueError('Current dataset hash differs from declared plan: '+item['id'])
        cases=json.loads(data)
        components.append({'id':item['id'],'path':item['path'],'sha256':actual,'cases':len(cases),
            'constructed_groups':len({c['family_id'] for c in cases}),
            'splits':dict(Counter(c['split'] for c in cases)),
            'association_states':dict(Counter(str(c['ground_truth_correlated']) for c in cases))})
    issues=[{'id':i['id'],'title':i['title'],'priority':i['priority'],'status':i['status'],
             'classification':('accepted_limit' if i['status']=='accepted_scope_limit' else
                 'closed_within_scope' if i['status']=='resolved' else 'primary_evidence_gate' if i['id'] in PRIMARY_GATES else 'separate_claim_or_repair_gate'),
             'current_assessment':assessment(i)} for i in reg['issues']]
    return {'version':VERSION,'plan_version':plan['plan_version'],'plan_sha256':hashlib.sha256(raw).hexdigest(),
        'components':components,'active_cases':sum(c['cases'] for c in components),
        'issues':issues,'issue_counts':dict(Counter(i['status'] for i in issues)),
        'scope':'Finite, formal-policy controlled architecture comparison. Constructed rows/groups are dependent; no real-world accuracy, human validation or agent-necessity claim.',
        'workflow_selection':plan.get('workflow_study_selection'),
        'model_confirmation':('All-attempt workflow study selected by the user. Earlier usability gates remain failed diagnostics, not inclusion filters. Final repeated outcomes are still required; no paid run is authorized by preparation.' if plan.get('experimental_interpretation') else 'Required for the repaired runtime; offline checks are not real model outcomes.'),
        'historical_results':'Earlier paid results retain their original source/policy, scores and engineering criteria. No automatic rescoring or paid rerun.',
        'study_locks':'Any code/plan/config change requires newly prepared and checked locks. At most one paid evaluation per new explicit user instruction.'}


def render(data):
    counts=data['issue_counts']
    lines=['# Current dataset and implementation status','',
        f'Generated from plan **{data["plan_version"]}**, the issue register and actual task-file hashes. Do not read dated historical snapshots as this status.','',
        f'**{data["active_cases"]} active cases; {len(data["issues"])} issue IDs: {counts.get("resolved",0)} resolved within scope, {counts.get("open",0)} open and {counts.get("accepted_scope_limit",0)} accepted limits.**','',
        data['scope'],'','| Component | Cases | Constructed groups |','|---|---:|---:|']
    lines += [f'| {c["id"]} | {c["cases"]} | {c["constructed_groups"]} |' for c in data['components']]
    if data.get('workflow_selection'):
        selected=data['workflow_selection']
        lines += ['', 'Prepared workflow study: '+', '.join(selected['component_ids'])+
                  f"; {selected['repetitions']} repetitions, all test cases, all three conditions. Other components remain available but outside this initial frozen study.",'']
    lines += ['',data['model_confirmation'],data['historical_results'],data['study_locks'],'',
        'The full source/annotation verification saved under reports/source_gate_verification_078 required no stored-data migration. That is a dated verification record, not an automatic pass for future data revisions. Source/checker agreement alone is insufficient: named specification mutations and scoring counterexamples are separate evidence.','',
        'The scored native public reference now aggregates all candidate events. Its current complete development-grid coverage is measured separately from model accuracy. The deterministic ceiling is not proof that multiple agents or LLMs are necessary.','',
        'Missing/conflicting observations, authorization and presentation cohorts remain separate from the configuration grid. Their complete interactions with every topology/format/load are not tested; do not infer them from separate component results.','',
        'See [the complete current issue list](DATASET_IMPLEMENTATION_ISSUES.md), [initial audit](../reports/deep_audit_076/report.md), and [running repair log](EVALUATION_PROGRESS.md).','']
    return '\n'.join(lines)


def render_issues(data):
    lines=['# Complete current dataset and implementation issue list','',
        'Titles preserve original findings. The current-assessment column distinguishes repaired scope, live evidence gates and deferred claims. Old evidence prose is historical, not deleted.','',
        '| ID | Priority | Status | Original issue | Current assessment |','|---|---|---|---|---|']
    for i in data['issues']:
        lines.append('| '+' | '.join(str(i[k]).replace('|','/') for k in ('id','priority','status','title','current_assessment'))+' |')
    return '\n'.join(lines)+'\n'


def write(root='.',data=None):
    root=Path(root);data=collect(root) if data is None else data
    (root/'docs/EVALUATION_CURRENT_STATUS.json').write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    (root/'docs/EVALUATION_CURRENT_STATUS.md').write_text(render(data),encoding='utf-8')
    (root/'docs/DATASET_IMPLEMENTATION_ISSUES.md').write_text(render_issues(data),encoding='utf-8')


def check(root='.'):
    root=Path(root);data=collect(root)
    return (json.loads((root/'docs/EVALUATION_CURRENT_STATUS.json').read_text(encoding='utf-8'))==data and
        (root/'docs/EVALUATION_CURRENT_STATUS.md').read_text(encoding='utf-8')==render(data) and
        (root/'docs/DATASET_IMPLEMENTATION_ISSUES.md').read_text(encoding='utf-8')==render_issues(data))
