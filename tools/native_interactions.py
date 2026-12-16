"""Private exact-event annotations for native synthetic endpoint observations."""
import json
import re
from email import message_from_string
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit

from state.interactions import SupportedInteraction
from tools.architecture_dataset import artifact, encoded, sha

VERSION = 'interaction_truth_v3_native_identity'


def _links(email, bundle, derived):
    msg = message_from_string(email)
    urls = re.findall(r'https://[^\s]+', msg.get_payload())
    if len(urls) != 1:
        raise ValueError('Native interactions need one observed email destination')
    url = urlsplit(urls[0].rstrip('.'))
    account = parseaddr(msg['To'])[1].split('@')[0]
    to = [e['evidence_id'] for e in bundle['email']['evidence'] if e['raw_entry'].startswith('To:')]
    body = [e['evidence_id'] for e in bundle['email']['evidence'] if e.get('role')=='email_artifact' and urls[0] in e['raw_entry']]
    receipt = [e['evidence_id'] for e in bundle['email']['evidence'] if e.get('role')=='receiver_observation']
    if len(to)!=1 or len(body)!=1 or len(receipt)!=1:
        raise ValueError('Native interaction lacks unique recipient/link/receipt support')
    links = []
    for index, value in enumerate(derived['event_states']):
        if value is not True:
            continue
        log = bundle['log']['evidence'][index]
        network = [bundle['ip']['evidence'][i]['evidence_id'] for i in derived['network_support'][index]]
        links.append(SupportedInteraction(hostname=url.hostname, destination_ip=derived['log_rows'][index]['destination_ip'],
            user_id=account,path=url.path,log_evidence_id=log['evidence_id'],
            evidence_ids=sorted(to+body+receipt+[log['evidence_id']]+network)).model_dump())
    return links


def build(dataset, output):
    from tools.generalization_dataset import source_case, decode_native, validate_dataset, observed_targets
    from tools.generalization_semantics import check_dataset
    dataset, output = Path(dataset), Path(output)
    if output.exists():
        raise ValueError('Native interaction sidecars are immutable')
    cases = json.loads(dataset.read_text())
    bundles = validate_dataset(cases,dataset)
    checked = check_dataset(dataset)
    if not checked['passed']:
        raise ValueError('Separate native semantics must pass before annotation')
    result = {'version':VERSION,'dataset_sha256':sha(dataset.read_bytes()),'annotation_policy':'source_identity_policy_v1',
        'scope':'Exact source-bound event associations, including endpoint-port and every alias/translation support record. Ports are identified by the exact log event ID; no host-safety/causation or expert-validity claim.',
        'cases':{}}
    for case in cases:
        email, log_text, network_text, receipt, mode = source_case(case,dataset)
        logs, network = decode_native(log_text,mode),decode_native(network_text,mode)
        derived = observed_targets(email,logs,network,receipt)
        if not isinstance(derived['associated'],bool):
            raise ValueError('Complete native graph cannot invent negative truth from uncertainty')
        derived['log_rows']=logs; bundle=bundles[case['scenario_id']]
        result['cases'][case['scenario_id']]={'links':_links(email,bundle,derived),'answerability':'answerable',
            'association_target':'supported_positive' if derived['associated'] else 'supported_negative',
            'available_evidence_ids':sorted(e['evidence_id'] for part in bundle.values() for e in part['evidence']),
            'negative_scope':'No supported event interaction under this synthetic policy; not proof of unrelated campaigns.'}
    # Validate in memory before exclusive publication; no incorrect sidecar is
    # made canonical merely because serialization completed.
    validate(result,dataset,cases,bundles)
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('xb') as stream:
        stream.write(encoded(result))
    return result


def validate(result,dataset,cases,bundles):
    from tools.generalization_dataset import source_case
    from tools.generalization_semantics import check_dataset, source_targets, _native
    dataset=Path(dataset)
    if result.get('version')!=VERSION or result.get('dataset_sha256')!=sha(dataset.read_bytes()) or result.get('annotation_policy')!='source_identity_policy_v1':
        raise ValueError('Native interaction source/version mismatch')
    ids=[c['scenario_id'] for c in cases]
    if len(ids)!=len(set(ids)) or set(result['cases'])!=set(ids):
        raise ValueError('Native annotation must cover every unique source case')
    checked=check_dataset(dataset)
    if not checked['passed']:
        raise ValueError('Separate native source semantics failed')
    for case in cases:
        if case.get('schema_version')!=12:
            raise ValueError('Native graph adapter requires homogeneous schema12')
        bundle=bundles[case['scenario_id']]
        frozen=artifact(dataset.parent,case['frozen_inputs']['file']).read_bytes()
        if sha(frozen)!=case['frozen_inputs']['sha256'] or json.loads(frozen)!=bundle:
            raise ValueError('Native graph public evidence differs from frozen source')
        email,log_text,network_text,receipt,mode=source_case(case,dataset)
        logs=_native(log_text,mode)[0];network=_native(network_text,mode)[0]
        # This checker implements its own parser/path algorithm and never calls
        # the annotation oracle or reads the expected case boolean to predict.
        derived=source_targets(email,logs,network,receipt);derived['log_rows']=logs
        if not isinstance(derived['associated'],bool):
            raise ValueError('Native graph is unanswerable, not a known empty graph')
        gold=result['cases'][case['scenario_id']]
        expected=_links(email,bundle,derived)
        links=[SupportedInteraction.model_validate(link).model_dump() for link in gold['links']]
        canonical=lambda values:sorted(json.dumps(v,sort_keys=True) for v in values)
        if canonical(links)!=canonical(expected):
            raise ValueError('Native exact interaction or complete alias/translation support disagrees with separate source truth')
        if gold.get('answerability')!='answerable' or gold.get('association_target')!=('supported_positive' if derived['associated'] else 'supported_negative'):
            raise ValueError('Native graph target/answerability mismatch')
        available=sorted(e['evidence_id'] for part in bundle.values() for e in part['evidence'])
        if gold.get('available_evidence_ids')!=available:
            raise ValueError('Native graph evidence inventory mismatch')
    return result
