"""Versioned non-LLM references with a public-observation prediction boundary.

Only majority fitting reads labels, and only development labels. Prediction
functions receive neither scenario wrappers nor held-out answers. Scoring joins
predictions to truth afterwards. No detector, judge, live tool or oracle imports.
"""
import hashlib
import json
import re
import csv
import time
import copy
from collections import Counter
from datetime import datetime, timedelta
from email import message_from_string
from email.utils import parseaddr, parsedate_to_datetime,format_datetime
from pathlib import Path
from urllib.parse import urlsplit

from tools.architecture_metrics import endpoint

VERSION = 'public_references_v8'
NAMES = ('majority', 'entity_overlap', 'public_join')
TARGETS = {'final_detected': 'ground_truth_malicious', 'correlated': 'ground_truth_correlated'}
SUPPORTED = {'majority': tuple(TARGETS), 'entity_overlap': ('correlated',), 'public_join': ('correlated',)}
EVIDENCE_KEYS = ('evidence_id', 'domain', 'raw_entry', 'timestamp', 'entities')


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def fit_majority(scenarios):
    """Freeze one global class per endpoint; ties choose False, never per stratum."""
    development = []
    for scenario in scenarios:
        if scenario.get('split') == 'development':
            development.append(scenario)
    counts, predictions = {}, {}
    for prediction, truth in TARGETS.items():
        values = [s[truth] for s in development if isinstance(s.get(truth), bool)]
        counts[prediction] = {'positive': sum(values), 'negative': len(values)-sum(values)}
        predictions[prediction] = sum(values) > len(values)/2 if values else None
    identifiers = sorted(s['scenario_id'] for s in development)
    return {'fit_split': 'development', 'development_cases': len(development),
            'development_ids_sha256': digest(identifiers), 'class_counts': counts,
            'predictions': predictions, 'tie_rule': 'False',
            'fit_scope': 'Global development prevalence only; no test/validation labels or private strata.'}


def public_observations(inputs, prepared):
    """Allowlist the actual shared source data; exclude paths and annotations."""
    result = {'raw_email': inputs.get('email'), 'sources': {
        domain: {'status': prepared.get(domain, {}).get('structured_data', {}).get('status', 'unavailable'),
                 'evidence': [{k: copy.deepcopy(e[k]) for k in EVIDENCE_KEYS if k in e}
                              for e in prepared.get(domain, {}).get('evidence', [])]}
        for domain in ('email', 'log', 'ip')}}
    email=prepared.get('email',{}).get('structured_data',{})
    if 'receipt_time' in email.get('assessment_context',{}):
        result['receiver_observation_required']=True
        result['receiver_observation']=copy.deepcopy(email.get('receiver_observation'))
    if 'raw_http_policy' in email.get('assessment_context',{}):
        result['raw_http_policy']=copy.deepcopy(email['assessment_context']['raw_http_policy'])
    context=email.get('assessment_context',{})
    if context.get('policy')=='source_identity_policy_v1':
        result['source_identity_policy']={'version':context['policy'],
            'credential_field_names':copy.deepcopy(context['credential_field_names']),
            'allowed_credential_receivers':copy.deepcopy(context['allowed_credential_receivers'])}
        for domain in ('log','ip'):
            result['sources'][domain]['source_format']=prepared[domain]['structured_data']['source_format']
    return result


def decision(value, reason, evidence_ids=()):
    return {'prediction': value, 'status': 'answered' if isinstance(value, bool) else 'abstained',
            'reason': reason, 'evidence_ids': sorted(set(evidence_ids))}


def overlap_prediction(public):
    """Any exact entity in two different domains; intentionally no threat filter."""
    owners = {}
    for domain, source in public['sources'].items():
        if source['status'] == 'unavailable':
            continue
        for record in source['evidence']:
            for entity in record.get('entities', []):
                owners.setdefault(entity, {}).setdefault(domain, []).append(record['evidence_id'])
    hits = [ids for domains in owners.values() if len(domains) >= 2 for ids in domains.values()]
    if hits:
        return decision(True, 'Exact entity co-occurs in at least two source domains; no victim, timing or threat check.',
                        [identifier for ids in hits for identifier in ids])
    if any(s['status'] != 'complete' or not s['evidence'] for s in public['sources'].values()):
        return decision(None, 'No observed overlap, but source coverage is incomplete.')
    return decision(False, 'Complete supplied observations contain no cross-domain exact entity overlap.')


def public_join(email, logs, network):
    """Legacy diagnostic join, kept stable for historical offline audit checks."""
    msg = message_from_string(email)
    urls = re.findall(r'https://[^\s]+', msg.get_payload())
    bindings = {r['dns_name']: r['address'] for r in network}
    recipient = parseaddr(msg['To'])[1].split('@')[0]
    delivered = parsedate_to_datetime(msg['Date'])
    for raw in urls:
        url = urlsplit(raw.rstrip('.'))
        for row in logs:
            if (row.get('action') == 'blocked_secret_submission' and
                bindings.get(url.hostname) == row.get('destination_ip') and
                url.path == row.get('path') and recipient == row.get('user_id') and
                0 <= (datetime.fromisoformat(row['timestamp'].replace('Z', '+00:00')) - delivered).total_seconds() <= 3600):
                return True
    return False


def join_prediction(public):
    """Scored v1 adapter: complete single-log fixtures and contemporaneous bindings.

    This is a task-specific reference, not a general incident or vulnerability
    oracle. Ambiguous, stale or unsupported observations abstain explicitly.
    """
    if 'source_identity_policy' in public:
        return native_identity_join(public)
    if 'raw_http_policy' in public:
        return raw_http_join(public)
    sources = public['sources']
    if not isinstance(public.get('raw_email'), str) or any(sources[d]['status'] != 'complete' for d in ('email','log','ip')):
        return decision(None, 'Complete email, log and network observations are required by the v1 join adapter.')
    try:
        email = public['raw_email']
        msg = message_from_string(email)
        body = msg.get_payload()
        receipt=public.get('receiver_observation')
        if not isinstance(body, str) or not msg.get('To') or (not msg.get('Date') and not public.get('receiver_observation_required')):
            return decision(None, 'Unsupported email structure, recipient or delivery time.')
        if not parseaddr(msg['To'])[1]:
            return decision(None, 'Unsupported recipient identity.')
        join_email=email
        if public.get('receiver_observation_required'):
            if (not isinstance(receipt,dict) or receipt.get('source')!='simulated_mail_gateway' or
                not receipt.get('message_handle') or isinstance(receipt.get('clock_uncertainty_seconds'),bool) or
                receipt.get('clock_uncertainty_seconds')!=0):
                return decision(None,'The receiver-time adapter needs an explicit supported, zero-uncertainty receipt; sender Date is not a fallback.')
            delivered=datetime.fromisoformat(receipt['received_at'].replace('Z','+00:00'))
            if delivered.microsecond:return decision(None,'Fractional receiver time is outside this conservative reference adapter.')
            # The raw historic helper uses Date. Adapt only its internal input;
            # public observations and model-visible sender headers stay intact.
            del msg['Date'];msg['Date']=format_datetime(delivered);join_email=msg.as_string()
        else:
            delivered = parsedate_to_datetime(msg['Date'])
        if delivered.tzinfo is None:
            return decision(None, 'Delivery time has no timezone.')
        logs = [json.loads(e['raw_entry']) for e in sources['log']['evidence']]
        network = [json.loads(e['raw_entry']) for e in sources['ip']['evidence']]
        if len(logs) != 1 or not network or not all(isinstance(r, dict) for r in logs+network):
            return decision(None, 'The v1 adapter requires one log record and structured network bindings.')
        bindings = {}
        for row in network:
            hostname, address = row['dns_name'], row['address']
            if not isinstance(hostname,str) or not isinstance(address,str) or hostname in bindings:
                return decision(None, 'Duplicate or malformed network binding; ambiguity is not a negative.')
            observed = datetime.fromisoformat(row['timestamp'].replace('Z','+00:00'))
            if observed.tzinfo is None or observed != delivered:
                return decision(None, 'The v1 adapter supports session-contemporaneous bindings only; stale/unknown validity abstains.')
            bindings[hostname] = address
        urls = [urlsplit(raw.rstrip('.')) for raw in re.findall(r'https://[^\s]+', body)]
        if not urls or any(url.hostname not in bindings for url in urls):
            return decision(None, 'Email destination is absent from complete supported network bindings.')
        row = logs[0]
        if row.get('action') not in ('blocked_secret_submission','document_fetch','sql_injection_probe'):
            return decision(None, 'Log action is outside the frozen v1 reference vocabulary.')
        required = ('destination_ip','path','user_id','timestamp')
        if any(not isinstance(row.get(k),str) or not row[k] for k in required):
            return decision(None, 'Log interaction fields are incomplete.')
        occurred = datetime.fromisoformat(row['timestamp'].replace('Z','+00:00'))
        if occurred.tzinfo is None:
            return decision(None, 'Log timestamp has no timezone.')
        # An explicit interval is a stronger applicability contract than the
        # legacy point-time fixture. Validate it without importing an oracle.
        recipient=parseaddr(msg['To'])[1].split('@')[0]
        requires_binding=(row['action']=='blocked_secret_submission' and row['user_id']==recipient and
            any(url.path==row['path'] for url in urls) and 0<=(occurred-delivered).total_seconds()<=3600)
        if requires_binding:
            for observation in network:
                if 'binding_valid_from' in observation or 'binding_valid_until' in observation:
                    start=datetime.fromisoformat(observation['binding_valid_from'].replace('Z','+00:00'))
                    end=datetime.fromisoformat(observation['binding_valid_until'].replace('Z','+00:00'))
                    captured=datetime.fromisoformat(observation['timestamp'].replace('Z','+00:00'))
                    if start.tzinfo is None or end.tzinfo is None or not start<=captured<=occurred<=end:
                        return decision(None,'Explicit binding interval/capture does not support this interaction; no negative inferred.')
        answer = public_join(join_email, logs, network)
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        return decision(None, 'Malformed or unsupported public observation; no label inferred.')
    ids = [e['evidence_id'] for source in sources.values() for e in source['evidence']]
    return decision(answer, 'Public hostname/address, user, path and forward one-hour interaction join; not evidence of compromise.', ids)


def native_identity_join(public):
    """Source-only native-format reference with explicit address/port resolution.

    Shared low-level codecs/graph primitives are public source utilities, not a
    label oracle. Separate native semantics use their own parser/path algorithm.
    """
    from tools.native_identity import decode_native, resolve_endpoint, utc_time
    import math
    try:
        sources=public['sources'];policy=public['source_identity_policy']
        from tools.native_email import credential_request
        gate=credential_request(public['raw_email'])
        if gate is False:return decision(False,'The email does not meet the required external credential-disclosure target gate.')
        if policy['version']!='source_identity_policy_v1' or any(sources[d]['status']!='complete' for d in ('email','log','ip')):
            return decision(None,'Complete native observations and declared policy required.')
        def rows(domain):
            mode=sources[domain]['source_format'];result=[]
            for item in sources[domain]['evidence']:
                text=item['raw_entry']
                parsed=decode_native('['+text+']' if mode=='json_array' else text,mode)
                if len(parsed)!=1:raise ValueError('One native record per evidence ID required')
                result.extend(parsed)
            return result
        logs,network=rows('log'),rows('ip')
        if not logs or not network:
            return decision(None,'Observed candidate events and identity records are required.')
        if len(logs)>1:
            answers=[]
            for item in sources['log']['evidence']:
                scoped=copy.deepcopy(public)
                scoped['sources']['log']['evidence']=[copy.deepcopy(item)]
                answers.append(native_identity_join(scoped))
            value=True if any(a['prediction'] is True for a in answers) else None if any(a['prediction'] is None for a in answers) else False
            ids={i for a in answers if value is not True or a['prediction'] is True for i in a['evidence_ids']}
            return decision(value,'Source-only per-event native join: any supported candidate is positive; otherwise preserve unresolved candidates, or exclude every candidate.',ids)
        email=public['raw_email'];msg=message_from_string(email);body=msg.get_payload()
        if not isinstance(body,str):return decision(None,'Unsupported native email body.')
        urls=[urlsplit(u.rstrip('.')) for u in re.findall(r'https://[^\s]+',body)]
        user=parseaddr(msg.get('To',''))[1].split('@')[0]
        if len(urls)!=1 or not user or not urls[0].hostname:return decision(None,'Unique destination and account required.')
        row=logs[0];url=urls[0]
        if row.get('action')!='http_request' or not isinstance(row.get('submitted_fields'),list):
            return decision(None,'Unsupported HTTP observations.')
        if (not set(row['submitted_fields']).intersection(policy['credential_field_names']) or
            row.get('destination_ip') in policy['allowed_credential_receivers'] or row.get('user_id')!=user or row.get('path')!=url.path):
            return decision(False,'A necessary protected-request/victim/resource condition definitely fails.')
        receipt=public.get('receiver_observation')
        bound=message_from_string(email);del bound['Date']
        interval=None;event=utc_time(row.get('timestamp'))
        if event is None:return decision(None,'Unknown request execution time.')
        if isinstance(receipt,dict) and receipt.get('source')=='simulated_mail_gateway' and receipt.get('message_handle')=='message-'+hashlib.sha256(bound.as_string().encode()).hexdigest()[:16]:
            error=receipt.get('clock_uncertainty_seconds');nominal=utc_time(receipt.get('received_at'))
            if nominal is not None and not isinstance(error,bool) and isinstance(error,(float,int)) and math.isfinite(error) and error>=0:
                try:interval=nominal-timedelta(seconds=error),nominal+timedelta(seconds=error)
                except OverflowError:pass
        if interval is not None and (interval[1]<event-timedelta(hours=1) or interval[0]>event):
            return decision(False,'Observed request is definitely outside the receiver-relative window.')
        resolved=resolve_endpoint(network,url.hostname,url.port or 443,event)
        if resolved is None:return decision(None,'Required alias/binding/translation path is unavailable or contradictory.')
        endpoint,_=resolved
        ids=[e['evidence_id'] for source in sources.values() for e in source['evidence']]
        if endpoint!=(row.get('destination_ip'),row.get('destination_port')):
            return decision(False,'Resolved address AND port do not match the observed request.',ids)
        if interval is None:return decision(None,'No usable receiver observation for an otherwise matching interaction.')
        if not event-timedelta(hours=1)<=interval[0]<=interval[1]<=event:
            return decision(None,'Receiver uncertainty crosses the interaction boundary.')
        if gate is None:return decision(None,'Email meaning is outside the bounded credential-request grammar.')
        return decision(True,'Public native victim/resource/clock and coherent endpoint-port path join; not causation or compromise.',ids)
    except (ValueError,KeyError,TypeError,IndexError,AttributeError,OverflowError):
        return decision(None,'Malformed or unsupported native source; no negative inferred.')


def raw_http_join(public):
    """Public interval join with explicit positive/negative/insufficient answers.

    No generator/oracle imports. Intersect/union the supported receipt-time
    intervals; missing or conflicting applicable evidence never proves absence.
    A known failed necessary condition may prove negative despite another gap.
    """
    import math
    try:
        sources=public['sources'];policy=public['raw_http_policy'];receipt=public.get('receiver_observation')
        if sources['email']['status']=='unavailable' or policy.get('version')!='raw_http_policy_v1':
            return decision(None,'Email/policy observations are unavailable or unsupported.')
        msg=message_from_string(public['raw_email']);body=msg.get_payload()
        if not isinstance(body,str):return decision(None,'Unsupported message body grammar.')
        urls=[urlsplit(u.rstrip('.')) for u in re.findall(r'https://[^\s]+',body)]
        account=parseaddr(msg.get('To',''))[1].split('@')[0]
        if len(urls)!=1 or not account or not urls[0].hostname:return decision(None,'Unsupported recipient/destination grammar.')
        from tools.native_email import excludes_credential_link
        if excludes_credential_link(public['raw_email']) or not re.search(r'password|mfa|authenticator|access token|cookie|session.*(?:export|token)|private.*key|api (?:token|secret)',body,re.I):
            return decision(False,'No credential-disclosure email interaction under the supplied grammar.')
        if not isinstance(receipt,dict) or receipt.get('source')!='simulated_mail_gateway':
            return decision(None,'Explicit receiver observation required; no sender-Date fallback.')
        bound=message_from_string(public['raw_email']);del bound['Date']
        if receipt.get('message_handle')!='message-'+hashlib.sha256(bound.as_string().encode()).hexdigest()[:16]:
            return decision(None,'Receiver observation does not bind to this message.')
        error=receipt.get('clock_uncertainty_seconds')
        if isinstance(error,bool) or not isinstance(error,(int,float)) or not math.isfinite(error) or error<0:
            return decision(None,'Receiver-clock uncertainty is unsupported.')
        nominal=datetime.fromisoformat(receipt['received_at'].replace('Z','+00:00'))
        if nominal.tzinfo is None:return decision(None,'Receiver time needs timezone.')
        low,high=nominal-timedelta(seconds=error),nominal+timedelta(seconds=error)
        logs=[] if sources['log']['status']=='unavailable' else [json.loads(e['raw_entry']) for e in sources['log']['evidence']]
        network=[] if sources['ip']['status']=='unavailable' else [json.loads(e['raw_entry']) for e in sources['ip']['evidence']]
        if not logs:return decision(None,'No log coverage; no negative invented.')
        url=urls[0];unknown=False;intervals=[]
        for row in logs:
            if row.get('action')!='http_request' or not isinstance(row.get('submitted_fields'),list):
                unknown=True;continue
            if not set(row['submitted_fields']).intersection(policy['credential_field_names']) or row.get('destination_ip') in policy['allowed_credential_receivers']:
                continue
            if any(not row.get(k) for k in ('timestamp','user_id','path','destination_ip')):
                unknown=True;continue
            event=datetime.fromisoformat(row['timestamp'].replace('Z','+00:00'))
            if event.tzinfo is None:unknown=True;continue
            earliest=event-timedelta(hours=1)
            if row['user_id']!=account or row['path']!=url.path or high<earliest or low>event:continue
            addresses=set();invalid=False
            for binding in network:
                if binding.get('dns_name','').casefold().rstrip('.')!=url.hostname.casefold().rstrip('.'):continue
                try:
                    start,end,capture=[datetime.fromisoformat(binding[k].replace('Z','+00:00')) for k in ('binding_valid_from','binding_valid_until','timestamp')]
                    if any(t.tzinfo is None for t in (start,end,capture)) or not start<=capture<=end:
                        invalid=True;continue
                    if start<=event<=end and capture<=event:addresses.add(binding['address'])
                except (KeyError,ValueError,TypeError,AttributeError):invalid=True
            if invalid or len(addresses)!=1:unknown=True
            elif row['destination_ip'] in addresses:intervals.append((max(low,earliest),min(high,event)))
        covered=low
        for first,last in sorted(intervals):
            if first>covered:break
            covered=max(covered,last)
            if covered>=high:
                ids=[e['evidence_id'] for source in sources.values() for e in source['evidence']]
                return decision(True,'Every supported receipt time has a matching raw credential interaction and unique event-time binding.',ids)
        return decision(None if intervals or unknown else False,'Possible interaction remains unresolved.' if intervals or unknown else 'A necessary interaction condition fails in the supported observations.')
    except (KeyError,ValueError,TypeError,AttributeError,OverflowError):
        return decision(None,'Malformed/unsupported raw public observations; no negative invented.')


def predict(public, majority):
    """No scenario wrapper or truth argument crosses this boundary."""
    result = {'majority': {target: decision(value, 'Frozen development majority.' if value is not None else 'No known development labels for this endpoint.')
                           for target,value in majority['predictions'].items()}}
    for name, rule in (('entity_overlap',overlap_prediction),('public_join',join_prediction)):
        try:
            answer = rule(public)
        except (ValueError,TypeError,KeyError,IndexError,AttributeError):
            answer = decision(None, 'Malformed or unsupported public observation; reference abstained.')
        result[name] = {'correlated': answer}
    return result


def score(rows, prediction, truth, supported=True):
    if not supported:
        return {'status':'endpoint_not_defined', 'planned_cases':len(rows), 'attempted':0,
                'reason':'This reference predicts correlation only; it makes no threat-detection prediction.'}
    from tools.decision_metrics import binary_score
    return {**binary_score(rows,prediction,truth),'status':'scored'}


def run_references(scenarios, publics, majority, dataset_hash, selected_split):
    """Predict first, then attach private truth for scoring and artifact pairing."""
    started = time.perf_counter()
    identifiers = [s['scenario_id'] for s in scenarios]
    if len(identifiers) != len(set(identifiers)) or set(identifiers) != set(publics):
        raise ValueError('References require exactly the selected unique case IDs')
    results = {name:[] for name in NAMES}
    for scenario in scenarios:
        identifier = scenario['scenario_id']
        public = publics[identifier]
        forecasts = predict(public, majority)
        for name in NAMES:
            row = {'scenario_id':identifier, 'public_input_sha256':digest(public),
                   'decisions':forecasts[name], 'ground_truth_malicious':scenario['ground_truth_malicious'],
                   'ground_truth_correlated':scenario['ground_truth_correlated'],
                   'dataset_annotations':{k:scenario[k] for k in ('scenario_type','family_id','split')},
                   'final_detected':forecasts[name].get('final_detected',{}).get('prediction'),
                   'correlated':forecasts[name]['correlated']['prediction']}
            results[name].append(row)
    summary = {'protocol':VERSION, 'dataset_hash':dataset_hash, 'split':selected_split,
               'selected_cases':len(scenarios), 'selected_ids_sha256':digest(sorted(publics)),
               'fit':majority, 'fit_evaluation_overlap':selected_split == 'development',
               'code_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), 'references':{},
               'real_model_calls':0, 'live_tool_calls':0,
               'scope':'Versioned task-specific references on shared prepared observations. Not general security ground truth or a new inferential study.'}
    if publics and all('source_identity_policy' in p for p in publics.values()):
        summary['native_reference_boundary']='Native codecs and graph-resolution primitives are shared public utilities with annotation, not a label oracle. The separate semantic checker implements its own parser/path algorithm. All-positive activity labels do not assess balanced detection.'
    for name, rows in results.items():
        metrics = {prediction:score(rows,prediction,truth,prediction in SUPPORTED[name]) for prediction,truth in TARGETS.items()}
        strata = {stratum:{prediction:score([r for r in rows if r['dataset_annotations']['scenario_type']==stratum],prediction,truth,prediction in SUPPORTED[name])
                           for prediction,truth in TARGETS.items()} for stratum in sorted({r['dataset_annotations']['scenario_type'] for r in rows})}
        summary['references'][name] = {'metrics':metrics,'by_capability':strata,
            'decision_statuses':{prediction:dict(Counter(r['decisions'].get(prediction,{}).get('status','endpoint_not_defined') for r in rows)) for prediction in TARGETS}}
    from tools.shortcut_baselines import evaluate
    summary['construction_feature_diagnostics']=evaluate(scenarios,publics,majority.get('superficial_features'))
    if majority.get('operational_state_majority') is not None:
        from tools.uncertainty_metrics import reference_metrics
        summary['association_uncertainty']=reference_metrics(scenarios,results,majority['operational_state_majority'])
    summary['reference_batch_elapsed_seconds'] = time.perf_counter()-started
    summary['timing_scope'] = 'Reference prediction and scoring batch only; excludes fitting, source preparation and artifact IO. Not the detector timer scope.'
    return results, summary


def agent_comparisons(agent_results, reference_results):
    """Descriptive paired differences on every planned known-truth case, not success intersections."""
    comparisons = {}
    for arm, rows in agent_results.items():
        actual = {r['scenario_id']:r for r in rows}
        if len(actual) != len(rows):
            raise ValueError('Duplicate agent case IDs')
        comparisons[arm] = {}
        for name, refs in reference_results.items():
            expected = {r['scenario_id']:r for r in refs}
            if set(actual) != set(expected) or len(expected) != len(refs):
                raise ValueError('Agent and reference cases must match exactly')
            strata = sorted({r['dataset_annotations']['scenario_type'] for r in refs})
            scores = {}
            for scope in ['overall'] + strata:
                arows = rows if scope == 'overall' else [r for r in rows if r['dataset_annotations']['scenario_type'] == scope]
                brows = refs if scope == 'overall' else [r for r in refs if r['dataset_annotations']['scenario_type'] == scope]
                scores[scope] = {}
                for prediction, truth in TARGETS.items():
                    if prediction not in SUPPORTED[name]:
                        continue
                    if any(actual[k][truth] is not expected[k][truth] for k in actual):
                        raise ValueError('Agent and reference truth differs')
                    a, b = score(arows,prediction,truth),score(brows,prediction,truth)
                    av,bv = a['balanced_accuracy_all_attempts_percent'],b['balanced_accuracy_all_attempts_percent']
                    scores[scope][prediction] = {'agent':a,'reference':b,
                        'agent_minus_reference_balanced_accuracy_points':av-bv if av is not None and bv is not None else None,
                        'interpretation':'Descriptive paired all-attempt comparison; no new significance/equivalence claim.'}
            comparisons[arm][name] = {'overall':scores.pop('overall'),'by_capability':scores}
    return comparisons


def write_references(directory, results, summary):
    directory = Path(directory); directory.mkdir(parents=True, exist_ok=True)
    for name, rows in results.items():
        (directory/f'{name}.jsonl').write_text(''.join(json.dumps(row,ensure_ascii=False)+'\n' for row in rows),encoding='utf-8')
    (directory/'summary.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False),encoding='utf-8')
    identity=summary.get('evaluation_identity',{})
    identity_columns=['run_id','suite','component_id','data_schema_version','dataset_path','dataset_protocol','source_file_sha256','selected_records_sha256','split','execution_mode','reference_protocol']
    stamp={k:identity.get(k) for k in identity_columns if k not in ('dataset_protocol','reference_protocol')}
    stamp.update(dataset_protocol=identity.get('protocol'),reference_protocol=summary['protocol'])
    columns = identity_columns+['reference','scope','endpoint','status','attempted','known_truth','answered',
               'accuracy_all_attempts_percent','balanced_accuracy_all_attempts_percent','coverage_percent',
               'positive_class_correct_percent','negative_class_correct_percent',
               'precision_answered_predictions_percent','recall_all_attempts_percent',
               'false_link_rate_all_known_negatives_percent','correct_rejection_rate_all_known_negatives_percent']
    with (directory/'metrics.csv').open('w',newline='',encoding='utf-8') as stream:
        writer = csv.DictWriter(stream,fieldnames=columns,extrasaction='ignore');writer.writeheader()
        for name, ref in summary['references'].items():
            for scope, values in {'overall':ref['metrics'],**ref['by_capability']}.items():
                for target, metrics in values.items():
                    writer.writerow({**stamp,'reference':name,'scope':scope,'endpoint':target,**metrics})
