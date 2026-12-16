"""Versioned exact interaction truth and all-attempt link scoring.

The sidecar is private evaluation data bound to immutable source hashes. Models
receive the shared contract and public evidence, never this annotation file.
"""
import json
from collections import Counter
from email import message_from_string
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit
import re

from state.interactions import SupportedInteraction
from tools.architecture_dataset import artifact,encoded,sha
from tools.evaluation import validated_incident,available_incident

VERSION='interaction_truth_v1'
PARTIAL_VERSION='interaction_truth_v2'


def identity(link):
    return (link['hostname'].casefold().rstrip('.'),link['destination_ip'],link['user_id'],link['path'],link['log_evidence_id'])


def _observations(case,bundle):
    email=next(e['input_data'] for e in case['events'] if e['task_type']=='email_analysis')
    logs=[json.loads(e['raw_entry']) for e in bundle['log']['evidence']]
    network=[json.loads(e['raw_entry']) for e in bundle['ip']['evidence']]
    return email,logs,network,bundle['email']['structured_data']['receiver_observation']


def _generate(case,bundle):
    from tools.receipt_dataset import truth
    if case.get('schema_version') in (10,13):
        from tools.raw_observation_dataset import truth
    elif case.get('schema_version')==11:
        from tools.uncertainty_dataset import truth
    email,logs,network,receipt=_observations(case,bundle)
    if truth(email,logs,network,case['ground_truth_rationale']['rule'],receipt)[1] is not True:return []
    msg=message_from_string(email);body=msg.get_payload()
    urls=[urlsplit(u.rstrip('.')) for u in re.findall(r'https://[^\s]+',body)]
    if len(urls)!=1:raise ValueError('Exact interaction annotation requires a unique email destination')
    url=urls[0];recipient=parseaddr(msg['To'])[1].split('@')[0]
    body_ids=[e['evidence_id'] for e in bundle['email']['evidence'] if e.get('role')=='email_artifact' and
              any(u in e['raw_entry'] for u in re.findall(r'https://[^\s]+',body))]
    to_ids=[e['evidence_id'] for e in bundle['email']['evidence'] if e['raw_entry'].startswith('To:')]
    receipt_ids=[e['evidence_id'] for e in bundle['email']['evidence'] if e.get('role')=='receiver_observation']
    if len(body_ids)!=1 or len(to_ids)!=1 or len(receipt_ids)!=1:raise ValueError('Unsupported canonical email support')
    links=[]
    for row,item in zip(logs,bundle['log']['evidence']):
        if truth(email,[row],network,case['ground_truth_rationale']['rule'],receipt)[1] is not True:continue
        from tools.evidence import utc_time
        event_time=utc_time(row['timestamp'])
        binding_ids=[e['evidence_id'] for e,r in zip(bundle['ip']['evidence'],network)
                     if r['dns_name'].casefold().rstrip('.')==url.hostname.casefold().rstrip('.') and r['address']==row['destination_ip']
                     and utc_time(r['binding_valid_from'])<=event_time<=utc_time(r['binding_valid_until'])
                     and utc_time(r['timestamp'])<=event_time]
        if len(binding_ids)!=1:raise ValueError('Unsupported canonical binding support')
        support=sorted(body_ids+to_ids+receipt_ids+binding_ids+[item['evidence_id']])
        links.append(SupportedInteraction(hostname=url.hostname,destination_ip=row['destination_ip'],user_id=recipient,
            path=url.path,log_evidence_id=item['evidence_id'],evidence_ids=support).model_dump())
    return links


def build_link_truth(dataset,output):
    from tools.receipt_dataset import validate_dataset
    dataset,output=Path(dataset),Path(output)
    if output.exists():raise ValueError('Link annotations are immutable; choose a new sidecar version')
    cases=json.loads(dataset.read_text())
    if cases and all(c.get('schema_version')==12 for c in cases):
        from tools.native_interactions import build
        return build(dataset,output)
    if cases and cases[0].get('schema_version')==10:
        from tools.raw_observation_dataset import validate_dataset
    elif cases and cases[0].get('schema_version')==13:
        from tools.presentation_dataset import validate_dataset
    elif cases and cases[0].get('schema_version')==11:
        from tools.uncertainty_dataset import validate_dataset
    bundles=validate_dataset(cases,dataset)
    from tools.semantic_validation import check_dataset
    if not check_dataset(dataset)['passed']:raise ValueError('Separate source semantics must pass before link annotation')
    partial=cases[0].get('schema_version')==11
    result={'version':PARTIAL_VERSION if partial else VERSION,'dataset_sha256':sha(dataset.read_bytes()),'annotation_policy':cases[0]['ground_truth_rationale']['policy_version'],
        'scope':'Exact observed same-victim interactions and canonical support under the synthetic policy; not causal or expert-validated incident graphs.',
        'cases':{c['scenario_id']:{'links':_generate(c,bundles[c['scenario_id']]),'answerability':'answerable',
            'available_evidence_ids':sorted(e['evidence_id'] for p in bundles[c['scenario_id']].values() for e in p['evidence']),
            'negative_scope':'No supported threat interaction under this case policy; not proof of unrelated campaigns.'} for c in cases}}
    if partial:
        for case in cases:
            label=case['evaluation_labels']['endpoints']['threat_association'];item=result['cases'][case['scenario_id']]
            item.update(answerability=label['answerability'],association_target=label['truth'])
            if label['answerability']=='unanswerable':item['negative_scope']='Unanswerable graph: the empty list is not known negative ground truth.'
    output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(encoded(result))
    load_link_truth(output,dataset,cases,bundles)
    return result


def load_link_truth(path,dataset,cases,bundles):
    from tools.semantic_validation import source_targets
    result=json.loads(Path(path).read_text());case_ids=[c['scenario_id'] for c in cases]
    if cases and all(c.get('schema_version')==12 for c in cases):
        from tools.native_interactions import validate
        return validate(result,dataset,cases,bundles)
    if result.get('version') not in (VERSION,PARTIAL_VERSION) or result.get('dataset_sha256')!=sha(Path(dataset).read_bytes()):raise ValueError('Link truth version/source hash mismatch')
    if len(case_ids)!=len(set(case_ids)) or set(result['cases'])!=set(case_ids):raise ValueError('Link truth must cover exactly all unique source cases')
    for c in cases:
        if c.get('schema_version') not in (9,10,11,13):raise ValueError('This link adapter requires supported receiver-timed or raw HTTP observations')
        if (c['schema_version']==11)!=(result['version']==PARTIAL_VERSION):raise ValueError('Link truth/answerability version does not match source protocol')
        if result.get('annotation_policy')!=c['ground_truth_rationale']['policy_version']:raise ValueError('Link annotation policy differs from source protocol')
        gold=result['cases'][c['scenario_id']];bundle=bundles[c['scenario_id']]
        partial=c['schema_version']==11
        derived=source_targets(*_observations(c,bundle),raw_policy=c['schema_version'] in (10,11,13))['associated']
        expected_answerability='answerable' if derived is not None else 'unanswerable'
        if gold.get('answerability')!=expected_answerability:raise ValueError('Link answerability disagrees with separate source-derived evidence')
        if partial:
            target='insufficient_evidence' if derived is None else 'supported_positive' if derived else 'supported_negative'
            if gold.get('association_target')!=target:raise ValueError('Link operational state differs from source-derived evidence')
        email,logs,network,receipt=_observations(c,bundle)
        # Independent source-derived algorithm determines which log events
        # actually link, rather than accepting the sidecar's positive boolean.
        expected_events={item['evidence_id'] for row,item in zip(logs,bundle['log']['evidence'])
            if source_targets(email,[row],network,receipt,raw_policy=c['schema_version'] in (10,11,13))['associated'] is True}
        links=[SupportedInteraction.model_validate(l).model_dump() for l in gold['links']]
        if len({identity(l) for l in links})!=len(links) or {l['log_evidence_id'] for l in links}!=expected_events:
            raise ValueError('Exact link events disagree with separate source-derived truth')
        records={e['evidence_id']:e for p in bundle.values() for e in p['evidence']}
        if gold.get('available_evidence_ids')!=sorted(records):raise ValueError('Link source inventory differs from actual public evidence')
        for link in links:
            if not set(link['evidence_ids'])<=set(records) or link['log_evidence_id'] not in link['evidence_ids']:
                raise ValueError('Link cites absent source evidence')
            row=json.loads(records[link['log_evidence_id']]['raw_entry'])
            if (link['destination_ip'],link['user_id'],link['path'])!=(row['destination_ip'],row['user_id'],row['path']):
                raise ValueError('Link victim/destination/resource disagrees with source event')
            supports=[records[e] for e in link['evidence_ids']]
            if len(supports)!=5 or len(set(link['evidence_ids']))!=5:
                raise ValueError('Canonical support has exactly one link, recipient, receipt, log and binding record')
            from tools.evidence import utc_time
            def supported_binding(e):
                if e['domain']!='ip':return False
                r=json.loads(e['raw_entry']);instant=utc_time(row['timestamp'])
                return (r.get('dns_name','').casefold().rstrip('.')==link['hostname'].casefold().rstrip('.') and
                    r.get('address')==link['destination_ip'] and
                    utc_time(r['binding_valid_from'])<=instant<=utc_time(r['binding_valid_until']) and utc_time(r['timestamp'])<=instant)
            if not any(supported_binding(e) for e in supports):raise ValueError('Link binding does not support the hostname/address and event interval')
            if not any(e.get('role')=='receiver_observation' and json.loads(e['raw_entry'])==receipt for e in supports):raise ValueError('Link omits receiver-time support')
            if not any(e['raw_entry'].startswith('To:') and parseaddr(e['raw_entry'][3:])[1].split('@')[0]==link['user_id'] for e in supports):raise ValueError('Link omits recipient support')
            if not any(any(urlsplit(u.rstrip('.')).hostname==link['hostname'] and urlsplit(u.rstrip('.')).path==link['path']
                           for u in re.findall(r'https://[^\s]+',e['raw_entry'])) for e in supports if e['domain']=='email' and e.get('role')=='email_artifact'):
                raise ValueError('Link omits email destination support')
    return result


def score_links(rows,truth,planned_ids):
    version=truth.get('version',VERSION)  # unversioned in-memory legacy metric fixtures
    if len(planned_ids)!=len(set(planned_ids)) or len(rows)!=len(planned_ids) or {r['scenario_id'] for r in rows}!=set(planned_ids):
        raise ValueError('Link scoring requires every planned unique case, including failures')
    seen=set();tp=fp=fn=grounded=exact=grounded_exact=positive_cases=negative_cases=false_link_cases=unanswered_negative=0
    states=Counter();precision_support=[];duplicate_assertions=0;class_correct=Counter()
    unknown_cases=unknown_correct=unsupported_definite=unknown_failed=0
    for row in rows:
        sid=row['scenario_id']
        if sid in seen or sid not in truth['cases']:raise ValueError('Link scores require unique planned cases with matching truth')
        seen.add(sid);gold=truth['cases'][sid]['links'];g={identity(l):l for l in gold}
        valid=False;predicted=[];association=None
        try:
            from tools.decision_metrics import decision,execution_failure
            failure=execution_failure(row)
            if failure:raise ValueError(failure['state'])
            # Exact graphs must obey the same endpoint/cache eligibility as
            # primary association scoring, including recognized contracts.
            if decision(row,'correlated')['execution']=='error':
                raise ValueError('Invalid or inconsistent association output')
            contract=row.get('result',{}).get('output_contract')
            if contract not in ('grounded_incident_v1','evidence_aware_incident_v1'):raise ValueError('Grounded output not produced')
            if version in (PARTIAL_VERSION,'interaction_truth_v3_native_identity') and contract!='evidence_aware_incident_v1':raise ValueError('This graph protocol requires explicit association certainty')
            incident=available_incident(row['result']) if contract=='evidence_aware_incident_v1' else validated_incident(row['result'])
            predicted=[l.model_dump() for l in incident.interactions]
            association=getattr(incident,'association_answer','supported_positive' if incident.correlated else 'supported_negative')
            if any(not set(l['evidence_ids'])<=set(truth['cases'][sid]['available_evidence_ids']) for l in predicted):
                predicted=[];raise ValueError('Unknown interaction evidence')
            states[incident.status]+=1;valid=True
        except (ValueError,TypeError,AttributeError):states['failed_or_unavailable']+=1
        if truth['cases'][sid].get('answerability')=='unanswerable':
            unknown_cases+=1
            unknown_correct+=valid and association=='insufficient_evidence'
            unsupported_definite+=valid and association in ('supported_positive','supported_negative')
            unknown_failed+=not valid
            continue
        if association=='insufficient_evidence':valid=False
        p={}
        for link in predicted:
            key=identity(link)
            if key in p:p[key]['evidence_ids']=sorted(set(p[key]['evidence_ids'])|set(link['evidence_ids']))
            else:p[key]=dict(link)
        # Graph edges are sets. Repetition neither earns another TP nor invents
        # a false edge; its support is combined and repetition is disclosed.
        duplicate_count=len(predicted)-len(p)
        duplicate_assertions+=duplicate_count
        common=set(g)&set(p);tp+=len(common);fp+=len(set(p)-set(g));fn+=len(set(g)-set(p))
        supported=set()
        for key in common:
            expected=set(g[key]['evidence_ids']);actual=set(p[key]['evidence_ids'])
            if expected<=actual:supported.add(key)
            precision_support.append(100*len(expected&actual)/len(actual) if actual else 0)
        grounded+=len(supported)
        same=valid and set(g)==set(p);fully_grounded=same and supported==set(g)
        exact+=same;grounded_exact+=fully_grounded
        class_correct['positive' if g else 'negative']+=fully_grounded
        positive_cases+=bool(g);negative_cases+=not bool(g)
        if not g:
            false_link_cases+=bool(predicted)
            unanswered_negative+=not valid
    rate=lambda n,d:100*n/d if d else None
    positive_rate=rate(class_correct['positive'],positive_cases)
    negative_rate=rate(class_correct['negative'],negative_cases)
    known_cases=len(rows)-unknown_cases
    return {'protocol':version,'attempted_cases':len(rows),'known_graph_truth_cases':known_cases,
        'unknown_graph_truth_cases':unknown_cases,'correct_explicit_uncertainty_cases':unknown_correct,
        'correct_uncertainty_percent':rate(unknown_correct,unknown_cases),
        'unsupported_definite_graph_answers':unsupported_definite,'failed_unknown_graph_cases':unknown_failed,
        'execution_states':dict(states),
        'tp_links':tp,'fp_links':fp,'fn_links':fn,'grounded_true_links':grounded,
        'duplicate_identity_assertions':duplicate_assertions,
        'link_precision_percent':rate(tp,tp+fp),'link_recall_all_attempts_percent':rate(tp,tp+fn),
        'link_f1_all_attempts_percent':100*2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None,
        'exact_link_set_accuracy_all_attempts_percent':rate(exact,known_cases),
        'grounded_exact_link_set_accuracy_all_attempts_percent':rate(grounded_exact,known_cases),
        'grounded_positive_case_correct_percent':positive_rate,'correct_rejection_all_negative_attempts_percent':negative_rate,
        'grounded_balanced_exact_case_accuracy_percent':(positive_rate+negative_rate)/2 if positive_rate is not None and negative_rate is not None else None,
        'canonical_support_precision_on_correct_links_percent':sum(precision_support)/len(precision_support) if precision_support else None,
        'positive_cases':positive_cases,'negative_cases':negative_cases,
        'false_link_case_rate_all_negatives_percent':rate(false_link_cases,negative_cases),
        'unanswered_negative_cases':unanswered_negative,
        'scope':'Exact structured interactions on known graph truth only; unanswerable graphs are scored separately for explicit uncertainty, never correct empty graphs. Free-text truth/causation is not assessed. Failure earns no correctness credit; partial completion is counted.'}
