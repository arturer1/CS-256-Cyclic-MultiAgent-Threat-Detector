"""Remove nonsemantic, label-exclusive wording; preserve source policy truth."""
import copy
import json
from collections import Counter
from email import message_from_string
from pathlib import Path
from tools.architecture_dataset import encoded,sha,put,artifact
from tools.receipt_dataset import validate_dataset,prepare,assess,truth,POLICY
from tools.controlled_dataset import outcomes

MARKER=' Reply with the confirmation reference when finished.'
TRANSFORMATION='remove_nonsemantic_closing_v1'


def build_dataset(source='data/architecture_v4/tasks.json',output='data/architecture_v5/tasks.json'):
    source,output=Path(source),Path(output);root=output.parent
    base=json.loads(source.read_text(encoding='utf-8'));validate_dataset(base,source)
    if output.exists() or output.with_suffix('.manifest.json').exists() or (root/'inputs').exists():
        raise ValueError('Choose a new successor directory; existing inputs are immutable')
    parent_hash=sha(source.read_bytes());cases=[];removed=0
    for parent in base:
        case=copy.deepcopy(parent);events={e['task_type']:e for e in case['events']}
        original=events['email_analysis']['input_data'];email=original.replace(MARKER,'')
        removed+=email!=original
        logs=json.loads(artifact(source.parent,events['log_analysis']['input_data']).read_text())
        network=json.loads(artifact(source.parent,events['ip_analysis']['observation_file']).read_text())
        receipt=json.loads(artifact(source.parent,events['email_analysis']['receipt_observation_file']).read_text())
        msg=message_from_string(email);del msg['Date']
        receipt['message_handle']='message-'+sha(msg.as_string().encode())[:16]
        bundle=prepare(email,logs,network,receipt)
        frozen_file,frozen_hash=put(root,'inputs',bundle)
        log_file,log_hash=put(root,'sources',logs);net_file,net_hash=put(root,'sources',network)
        receipt_file,receipt_hash=put(root,'sources',receipt)
        events['email_analysis'].update(input_data=email,input_sha256=sha(email.encode()),
            receipt_observation_file=receipt_file,receipt_observation_sha256=receipt_hash)
        events['log_analysis'].update(input_data=log_file,input_sha256=log_hash)
        events['ip_analysis'].update(observation_file=net_file,observation_sha256=net_hash)
        case.update(scenario_id=sha(encoded([parent['scenario_id'],TRANSFORMATION]))[:20],
            frozen_inputs={'file':frozen_file,'sha256':frozen_hash},
            provenance={**parent['provenance'],'generator':'architecture_v5','parent_scenario_id':parent['scenario_id'],
                'parent_dataset_sha256':parent_hash,'transformation':TRANSFORMATION})
        contract=assess(email,logs,network,case['ground_truth_rationale']['rule'],receipt)
        if truth(email,logs,network,case['ground_truth_rationale']['rule'],receipt)!=(parent['ground_truth_malicious'],parent['ground_truth_correlated']):
            raise ValueError('Wording-only transformation changed the policy target')
        case['evaluation_labels']=contract.model_dump();case['security_outcomes']=outcomes(case,bundle)
        cases.append(case)
    if not removed:raise ValueError('Source has no supported closing marker; refusing a no-op successor')
    output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(encoded(cases))
    output.with_suffix('.manifest.json').write_bytes(encoded({'schema_version':9,'annotation_policy':POLICY,
        'data_version':'architecture_v5','dataset_sha256':sha(output.read_bytes()),'parent_dataset_sha256':parent_hash,
        'cases':len(cases),'families':len({c['family_id'] for c in cases}),'splits':dict(Counter(c['split'] for c in cases)),
        'transformation':TRANSFORMATION,'changed_emails':removed,'source_kind':'synthetic',
        'holdout_status':'Successor of inspected families, not a pristine holdout.',
        'scope':'Remove nonsemantic closing phrase only. Raw-log action/alert conclusions, limited language/mechanism diversity and complete tiny sessions remain separate issues.'}))
    validate_dataset(cases,output)
    from tools.semantic_validation import check_dataset
    checked=check_dataset(output)
    if not checked['passed']:raise ValueError('Separate successor semantics failed: '+checked['issues'][0]['reason'])
    return output
