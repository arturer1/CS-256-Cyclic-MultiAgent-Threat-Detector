"""Full public-record access for controlled studies; request-level witnesses."""
import hashlib
import json
from collections import Counter
from tools.evidence import select_records,RECORD_TOKEN_BUDGET

VERSION = 'full_public_records_v1'
SELECTION_TOKENS = RECORD_TOKEN_BUDGET


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False).encode()).hexdigest()


def unique_records(records):
    result = {}
    for item in records:
        key=item['evidence_id']
        if key in result and digest(result[key])!=digest(item):
            raise ValueError('Conflicting public records share evidence ID '+key)
        result[key]=item
    return list(result.values())


def selection(records,require_complete=False):
    chosen=select_records(unique_records(records),token_budget=SELECTION_TOKENS)
    if require_complete and chosen['omitted_evidence_ids']:
        raise ValueError('Controlled full-evidence policy cannot omit records: '+json.dumps(chosen['omitted_evidence_ids']))
    return chosen


def witness(chosen):
    records=chosen['records']
    return {'version':VERSION,'selection_tokens':SELECTION_TOKENS,
        'selected_evidence_ids':[r['evidence_id'] for r in records],
        'omitted_evidence_ids':list(chosen['omitted_evidence_ids']),
        'selected_records_sha256':digest(records),
        'selected_domains':dict(Counter(r['domain'] for r in records))}


def preflight(bundles):
    """The full union fitting implies every deduplicated subset fits in any order."""
    cases={}
    from tools.redaction import redact
    for position,(sid,bundle) in enumerate(bundles.items(),1):
        if redact(bundle)[1]['changed']:
            raise ValueError('Controlled public research case #'+str(position)+' contains configured credentials; use synthetic placeholders before evaluation')
        records=unique_records(e for part in bundle.values() for e in part['evidence'])
        try:
            chosen=selection(records,require_complete=True)
        except ValueError as error:
            raise ValueError('Full-evidence preflight failed for '+sid+': '+str(error)) from error
        cases[sid]={'records':len(records),'public_records_sha256':digest(sorted(records,key=lambda r:r['evidence_id']))}
        assert len(chosen['records'])==len(records)
    return {'version':VERSION,'selection_tokens':SELECTION_TOKENS,'cases':len(cases),
        'case_access_sha256':digest(cases),'record_omissions':0,
        'scope':'Complete unique public source union fits the common selection allowance. Any deduplicated subset also fits regardless of record order. This does not certify semantic answerability, total prompt capacity or model correctness.'}


def check_requests(calls,bundle):
    """Check captured model inputs against the already validated frozen records."""
    records=unique_records(e for part in bundle.values() for e in part['evidence'])
    expected={e['evidence_id']:e for e in records}
    issues=[];verified=0;missing=0
    for index,call in enumerate(calls):
        try:
            context=json.loads(call['messages'][1][1]);chosen=context['evidence']
            actual=chosen['records'];ids=[e['evidence_id'] for e in actual]
            if len(ids)!=len(set(ids)):raise ValueError('duplicate selected record IDs')
            if chosen['omitted_evidence_ids']:raise ValueError('omitted public record IDs')
            if any(e['evidence_id'] not in expected or digest(e)!=digest(expected[e['evidence_id']]) for e in actual):
                raise ValueError('selected record differs from frozen public source')
            role=call['role']
            required=set(expected) if role=='synthesis' else {e['evidence_id'] for e in bundle[role]['evidence']}
            if not required<=set(ids):raise ValueError('required source records absent from request')
            if 'evidence_selection' not in call:
                missing+=1
                continue
            if call['evidence_selection']!=witness(chosen):raise ValueError('selection witness inconsistent with request')
            verified+=1
        except (KeyError,TypeError,IndexError,AttributeError,json.JSONDecodeError):
            missing+=1
        except ValueError as error:
            issues.append({'call_index':index,'reason':str(error)})
    return {'version':VERSION,'recorded_requests':len(calls),'verified_requests':verified,
        'missing_request_witnesses':missing,'issues':issues,
        'passed':False if issues else True if calls and not missing else None,
        'scope':'Captured selected records versus frozen sources; missing/no requests remain unverified. Citations and entity overlap do not prove semantic support.'}


def summarize(rows):
    accesses=[r.get('evidence_access') for r in rows]
    calls=[c for r in rows for c in r.get('calls',[])]
    selections=[c['evidence_selection'] for c in calls if c.get('evidence_selection',{}).get('version')==VERSION]
    return {'version':VERSION,'planned_attempts':len(rows),
        'verified_source_access_cases':sum(isinstance(a,dict) and a.get('passed') is True for a in accesses),
        'invalid_source_access_cases':sum(isinstance(a,dict) and a.get('passed') is False for a in accesses),
        'unverified_source_access_cases':sum(not isinstance(a,dict) or a.get('passed') is None for a in accesses),
        'recorded_requests':len(calls),'requests_with_selection_witness':len(selections),
        'requests_with_omissions':sum(bool(s['omitted_evidence_ids']) for s in selections),
        'omitted_evidence_ids':sorted({eid for s in selections for eid in s['omitted_evidence_ids']}),
        'local_context_rejections':sum(c.get('status')=='local_rejection' for c in calls),
        'maximum_estimated_prompt_tokens':max((c['estimated_prompt_tokens'] for c in calls if 'estimated_prompt_tokens' in c),default=None),
        'scope':'All attempts, including failures and absent witnesses. Selection retention is distinct from prompt capacity, semantic support and actual provider token usage.'}
