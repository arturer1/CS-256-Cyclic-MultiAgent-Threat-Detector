"""Offline integrity checks for versioned evaluation scenarios."""
import hashlib
import json
from pathlib import Path

from tools.corpus_validation import fingerprint
from tools.evidence import entities


def validate_dataset(scenarios, dataset_path=None):
    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError('Evaluation dataset must be a nonempty scenario list')
    if not all(isinstance(s, dict) for s in scenarios):
        raise ValueError('Each evaluation scenario must be an object')
    if any(s.get('schema_version')==13 for s in scenarios):
        from tools.presentation_dataset import validate_dataset as validate_presentation
        validate_presentation(scenarios,dataset_path)
        from tools.presentation_semantics import check_dataset
        checked=check_dataset(dataset_path)
        if not checked['passed']:raise ValueError('Separate presentation equivalence failed: '+checked['issues'][0]['reason'])
        return
    if any(s.get('schema_version')==12 for s in scenarios):
        from tools.generalization_dataset import validate_dataset as validate_native
        validate_native(scenarios,dataset_path)
        from tools.generalization_semantics import check_dataset
        checked=check_dataset(dataset_path)
        if not checked['passed']:raise ValueError('Separate native source semantics failed: '+checked['issues'][0]['reason'])
        return
    if any(s.get('schema_version')==11 for s in scenarios):
        from tools.uncertainty_dataset import validate_dataset as validate_partial
        validate_partial(scenarios,dataset_path)
        from tools.semantic_validation import check_dataset
        checked=check_dataset(dataset_path)
        if not checked['passed']:raise ValueError('Separate uncertainty semantic validation failed: '+checked['issues'][0]['reason'])
        return
    if any(s.get('schema_version')==10 for s in scenarios):
        from tools.raw_observation_dataset import validate_dataset as validate_raw
        validate_raw(scenarios,dataset_path)
        from tools.semantic_validation import check_dataset
        checked=check_dataset(dataset_path)
        if not checked['passed']:raise ValueError('Separate raw semantic validation failed: '+checked['issues'][0]['reason'])
        return
    if any(s.get('schema_version') == 9 for s in scenarios):
        from tools.receipt_dataset import validate_dataset as validate_receiver
        validate_receiver(scenarios,dataset_path)
        from tools.semantic_validation import check_dataset
        checked=check_dataset(dataset_path)
        if not checked['passed']:
            raise ValueError('Separate semantic validation failed: '+checked['issues'][0]['reason'])
        return
    if any(s.get('schema_version') == 8 for s in scenarios):
        from tools.temporal_dataset import validate_dataset as validate_temporal
        validate_temporal(scenarios, dataset_path)
        return
    if any(s.get('schema_version') == 7 for s in scenarios):
        from tools.controlled_dataset import validate_dataset as validate_controlled
        validate_controlled(scenarios, dataset_path)
        return
    if any(s.get('schema_version') == 6 for s in scenarios):
        from tools.architecture_dataset import validate_dataset as validate_architecture_dataset
        validate_architecture_dataset(scenarios, dataset_path)
        return
    if any(s.get('schema_version')==5 for s in scenarios):
        from tools.integrated_evaluation import validate_integrated
        validate_integrated(scenarios,dataset_path)
        return
    versioned = any('schema_version' in s for s in scenarios)
    if not versioned:
        return  # Legacy experiments retain their original protocol and labels.
    ids, emails = set(), set()
    for scenario in scenarios:
        identifier = scenario.get('scenario_id')
        if scenario.get('schema_version') != 4 or not identifier or identifier in ids:
            raise ValueError('Dataset requires version 4 and unique scenario IDs')
        ids.add(identifier)
        if any(not isinstance(scenario.get(k), bool) for k in ('ground_truth_malicious', 'ground_truth_correlated')):
            raise ValueError(f'{identifier}: explicit boolean ground truth required')
        if not scenario.get('ground_truth_rationale') or scenario.get('correlation_definition') != 'supported_cross_domain_threat_association':
            raise ValueError(f'{identifier}: missing ground-truth rationale or correlation definition')
        domains, malicious, observed_entities = set(), [], {}
        for event in scenario.get('events', []):
            domain, value = event.get('task_type'), event.get('input_data')
            if domain not in ('email_analysis', 'log_analysis') or domain in domains:
                raise ValueError(f'{identifier}: duplicate/unsupported domain; controlled IP fixtures are not part of v4')
            domains.add(domain)
            if not isinstance(value, str) or not value.strip() or not isinstance(event.get('is_malicious'), bool):
                raise ValueError(f'{identifier}: input and explicit domain label required')
            malicious.append(event['is_malicious'])
            provenance = event.get('provenance', {})
            if provenance.get('kind') not in ('synthetic', 'source_csv'):
                raise ValueError(f'{identifier}: event provenance required')
            if domain == 'email_analysis':
                actual = fingerprint(value)
                observed_entities[domain] = set(entities(value))
                if actual in emails:
                    raise ValueError(f'{identifier}: duplicate evaluation email')
                emails.add(actual)
                if event.get('label') not in ('phishing', 'legitimate') or event['is_malicious'] != (event['label'] == 'phishing'):
                    raise ValueError(f'{identifier}: spam/unknown is not confirmed attack ground truth')
                if provenance['kind'] == 'source_csv':
                    if (provenance.get('converter_version') != 'email_csv_v2' or
                            not provenance.get('label_mapping_verified') or
                            provenance.get('content_sha256') != actual):
                        raise ValueError(f'{identifier}: unverified source email')
            else:
                if event.get('label') not in ('malicious', 'benign') or event['is_malicious'] != (event['label'] == 'malicious'):
                    raise ValueError(f'{identifier}: log label mismatch')
                path = Path(value)
                if not path.is_file():
                    raise ValueError(f'{identifier}: missing log file {path}')
                raw = path.read_bytes()
                rows = json.loads(raw)
                if not isinstance(rows, list) or not rows:
                    raise ValueError(f'{identifier}: empty/invalid log artifact')
                actual = hashlib.sha256(raw).hexdigest()
                observed_entities[domain] = set(entities(json.dumps(rows)))
            if event.get('input_sha256') != actual:
                raise ValueError(f'{identifier}: changed input; regenerate a new dataset version')
        if domains != {'email_analysis', 'log_analysis'}:
            raise ValueError(f'{identifier}: email and log observations required')
        if scenario['ground_truth_malicious'] != any(malicious):
            raise ValueError(f'{identifier}: scenario and domain ground truth disagree')
        if scenario['ground_truth_correlated'] and not scenario['ground_truth_malicious']:
            raise ValueError(f'{identifier}: benign co-occurrence is not threat association')
        overlap = bool(observed_entities['email_analysis'] & observed_entities['log_analysis'])
        if scenario.get('entity_overlap_expected') is not overlap:
            raise ValueError(f'{identifier}: observed entity overlap disagrees with scenario design')
    if dataset_path:
        path = Path(dataset_path)
        manifest_path = path.with_suffix('.manifest.json')
        if not manifest_path.is_file():
            raise ValueError('Version 4 dataset requires its matching manifest')
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        if manifest.get('dataset_sha256') != hashlib.sha256(path.read_bytes()).hexdigest():
            raise ValueError('Dataset manifest hash mismatch')
