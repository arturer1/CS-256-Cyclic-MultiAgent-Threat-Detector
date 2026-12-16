"""Source-derived group diagnostics; family separation alone is not generalization.

This module neither predicts incident labels nor calls models. Group names are
declared transport/material and renderer categories, not an attack taxonomy.
"""
import hashlib
import json
import re
import itertools
from collections import Counter, defaultdict
from email import message_from_string
from pathlib import Path

VERSION = 'generalization_groups_v1'
SPLITS = ('development', 'validation', 'test')
MATERIALS = {
    'password_second_factor': {'password', 'mfa_code', 'otp', 'totp', 'authenticator_code', 'backup_code', 'recovery_code'},
    'browser_session_material': {'session_cookie', 'session_export', 'session_access_token'},
    'programmatic_api_credential': {'api_secret', 'api_token'},
    'private_signing_key': {'private_key', 'ssh_private_key'},
}
DIMENSIONS = ('request_material', 'email_instruction_grammar', 'email_container',
              'log_serialization', 'network_serialization', 'identity_resolution_mechanism')
CONFIGURATION_DIMENSIONS=('identity_structure','event_load','configuration_cell')


def text_signature(email):
    """Body-only lexical diagnostic; never an incident label or semantic oracle."""
    body=message_from_string(email).get_payload()
    if not isinstance(body,str):return None
    body=re.sub(r'https?://[^\s<>"\']+',' URL ',body,flags=re.I)
    body=re.sub(r'\d+',' NUMBER ',body)
    tokens=re.findall(r'[a-z]+',body.casefold())
    shingles={' '.join(tokens[i:i+3]) for i in range(max(0,len(tokens)-2))}
    return {'normalized_body_sha256':digest(' '.join(tokens).encode()),
            'hashed_three_word_shingles':sorted(digest(s.encode()) for s in shingles)}


def text_similarity_report(records,threshold=.65):
    if not 0<=threshold<=1:raise ValueError('Invalid lexical similarity threshold')
    categories={}
    for first,second in itertools.combinations(records,2):
        a,b=first.get('text_signature'),second.get('text_signature')
        if a is None or b is None:continue
        sa,sb=set(a['hashed_three_word_shingles']),set(b['hashed_three_word_shingles'])
        if not sa or not sb:continue
        similarity=len(sa&sb)/len(sa|sb)
        category='within_ancestor' if first['ancestor_group']==second['ancestor_group'] else 'cross_split' if first['split']!=second['split'] else 'same_split_different_ancestor'
        grammar='same_declared_grammar' if first['features']['email_instruction_grammar']==second['features']['email_instruction_grammar'] else 'different_declared_grammar'
        row=categories.setdefault(category+':'+grammar,{'pairs':0,'pairs_at_or_above_threshold':0,'exact_normalized_bodies':0,'maximum_jaccard':0})
        row['pairs']+=1;row['pairs_at_or_above_threshold']+=similarity>=threshold
        row['exact_normalized_bodies']+=a['normalized_body_sha256']==b['normalized_body_sha256']
        row['maximum_jaccard']=max(row['maximum_jaccard'],similarity)
    return {'available':bool(categories),'threshold':threshold,'categories':categories,
        'method':'Jaccard of body three-word shingles after replacing URLs and numbers; hashes retained instead of body text.',
        'scope':'Finite lexical reuse diagnostic, not semantic equivalence or proof of language independence. Within-ancestor reuse is intentional. Cross-split shared grammar is deliberate only in a cohort that holds grammar constant; report it, never silently call it unseen wording.'}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _source(root, name, expected):
    path = (root / name).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError('Generalization source escapes component')
    raw = path.read_bytes()
    if digest(raw) != expected:
        raise ValueError('Generalization source hash mismatch')
    return json.loads(raw)


def public_features(email, logs, network):
    """No case labels, split, family, variant, private rationale or oracle input."""
    message = message_from_string(email)
    body = message.get_payload()
    if message.is_multipart() or not isinstance(body, str):
        raise ValueError('This diagnostic does not classify an unspecified email renderer')
    if not isinstance(logs, list) or not isinstance(network, list):
        raise ValueError('Expected explicit JSON observation arrays')
    if any(not isinstance(row, dict) or not {'dns_name','address','binding_valid_from','binding_valid_until'}<=set(row) for row in network):
        raise ValueError('Unknown identity-resolution grammar; declare its features before use')
    material = set()
    for row in logs:
        fields = row.get('submitted_fields')
        if row.get('action') != 'http_request' or not isinstance(fields, list):
            raise ValueError('Unsupported log grammar; declare its features before use')
        for name, protected in MATERIALS.items():
            if protected.intersection(fields):
                material.add(name)
        if set(fields) - set().union(*MATERIALS.values()):
            material.add('other_form_fields')
    if message.get('X-Authorization-ID'):
        material.add('explicit_request_authorization')
        grammar = 'x_header_request_scope_and_prose'
    elif 'Continue at https://' in body:
        grammar = 'imperative_disclosure_then_continue_url'
    elif 'is ready at https://' in body:
        grammar = 'routine_ready_notice_then_url'
    else:
        raise ValueError('Unknown email instruction grammar; no silent grouping guess')
    if not material:
        material.add('no_observed_protected_form_fields')
    return {'request_material': sorted(material),
            'email_instruction_grammar': [grammar],
            'email_container': ['singlepart_rfc822_text'],
            'log_serialization': ['json_array_flat_http_request'] if logs else ['explicit_unavailable_log'],
            'network_serialization': ['json_array_flat_timed_binding'] if network else ['explicit_unavailable_binding'],
            'identity_resolution_mechanism': ['direct_timed_hostname_address'] if network else ['no_observed_identity_mapping']}


def load_component(path):
    """Verify the registered protocol first, then derive groups from raw sources."""
    from tools.dataset_validation import validate_dataset
    path = Path(path)
    raw = path.read_bytes()
    cases = json.loads(raw)
    if not cases or any(c.get('schema_version') not in (10, 11,12) for c in cases):
        raise ValueError('Grouping adapter supports raw HTTP or native schema 10/11/12 only')
    validate_dataset(cases, path)
    records = []
    for case in cases:
        if case['schema_version']==12:
            from tools.generalization_dataset import source_case,decode_native,features as native_features
            email,log_text,net_text,receipt,mode=source_case(case,path)
            configured=json.loads(path.with_suffix('.manifest.json').read_text()).get('cohort')=='configuration'
            observed=native_features(email,decode_native(log_text,mode),decode_native(net_text,mode),mode,configuration=configured)
            records.append({'case_id':case['scenario_id'],'ancestor_group':case['family_id'],'split':case['split'],'features':observed,'text_signature':text_signature(email)})
            continue
        events = {e['task_type']: e for e in case['events']}
        event = events['email_analysis']
        email = event['input_data']
        if digest(email.encode()) != event['input_sha256']:
            raise ValueError('Email changed during generalization audit')
        log = events['log_analysis']; net = events['ip_analysis']
        logs = _source(path.parent, log['input_data'], log['input_sha256'])
        network = _source(path.parent, net['observation_file'], net['observation_sha256'])
        features = public_features(email, logs, network)
        records.append({'case_id': case['scenario_id'], 'ancestor_group': case['family_id'],
                        'split': case['split'], 'features': features,'text_signature':text_signature(email)})
    return {'path': path.as_posix(), 'sha256': digest(raw), 'records': records}


def partition_report(records):
    """Report overlap, retaining its unit and avoiding an inferred quality score."""
    if not records or any(r.get('split') not in SPLITS for r in records):
        raise ValueError('Expected nonempty records with declared splits')
    if len({r['case_id'] for r in records}) != len(records):
        raise ValueError('Duplicate case in generalization partition')
    lineage = defaultdict(set)
    for row in records:
        lineage[row['ancestor_group']].add(row['split'])
        if (set(row['features']) not in (set(DIMENSIONS),set(DIMENSIONS+CONFIGURATION_DIMENSIONS)) or set(row['features'])!=set(records[0]['features'])) or any(
            not isinstance(values, list) or not values or
            any(not isinstance(v, str) or not v for v in values) or len(values) != len(set(values))
            for values in row['features'].values()
        ):
            raise ValueError('Incomplete, unknown or repeated generalization group annotation')
    dimensions = {}
    for dimension in records[0]['features']:
        groups = {split: Counter(value for row in records if row['split'] == split
                                 for value in row['features'][dimension]) for split in SPLITS}
        overlaps = {}
        for i, first in enumerate(SPLITS):
            for second in SPLITS[i + 1:]:
                shared = sorted(groups[first].keys() & groups[second].keys())
                overlaps[first + '_vs_' + second] = {
                    'shared_groups': shared,
                    'second_split_cases_with_shared_group': sum(
                        bool(set(row['features'][dimension]) & set(shared))
                        for row in records if row['split'] == second)}
        dimensions[dimension] = {'group_case_counts_by_split': groups, 'overlap': overlaps}
    return {'cases': len(records), 'ancestor_groups': len(lineage),
            'split_cases': dict(Counter(r['split'] for r in records)),
            'ancestor_groups_crossing_splits': sorted(k for k, v in lineage.items() if len(v) > 1),
            'dimensions': dimensions,'lexical_near_duplicates':text_similarity_report(records)}


def validate_holdout(records, dimensions):
    """A strict exclusion cohort must keep its declared group dimensions apart.

    Separate cohorts may hold out different dimensions. This does not prohibit
    a shared public task definition and does not certify unobserved attack types.
    """
    if not dimensions or len(set(dimensions)) != len(dimensions) or not set(dimensions) <= set(DIMENSIONS+CONFIGURATION_DIMENSIONS):
        raise ValueError('Declare nonempty unique supported holdout dimensions')
    report = partition_report(records)
    if set(report['split_cases']) != set(SPLITS):
        raise ValueError('A generalization cohort needs development, validation and test')
    if report['ancestor_groups_crossing_splits']:
        raise ValueError('Ancestral derivatives cross generalization splits')
    for dimension in dimensions:
        if any(row['shared_groups'] for row in report['dimensions'][dimension]['overlap'].values()):
            raise ValueError('Held-out group overlap: ' + dimension)
    return {'passed': True, 'held_out_dimensions': list(dimensions), 'report': report,
            'scope': 'Declared synthetic group exclusion only; no independent human review, unseen real attack or external source claim.'}


def audit(paths):
    components = []
    for path in paths:
        component = load_component(path)
        component['partition'] = partition_report(component.pop('records'))
        components.append(component)
    return {'version': VERSION, 'components': components, 'real_model_calls': 0, 'live_tool_calls': 0,
            'generalization_authorized': False,
            'scope': 'Source-derived grouping diagnostic. Components are separate, dependent lineages; no pooled performance or independent sample count.',
            'limitations': ['Material groups are a declared synthetic taxonomy, not independent attack mechanisms.',
                           'Container/serialization groups do not exhaust wording or implementation similarity.',
                           'Disjoint family IDs alone do not establish held-out mechanism, template, format or source generalization.',
                           'Passing group exclusion requires separate semantic checks, source lineage and honest test-access history.']}
