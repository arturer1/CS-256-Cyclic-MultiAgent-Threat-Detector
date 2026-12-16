"""Preserve CSV email content and require documented numeric label semantics."""
import argparse
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

from tools.corpus_validation import fingerprint

VERSION = 'email_csv_v2'
LABELS = {'legitimate', 'spam', 'phishing', 'unreviewed'}


def convert_email_csv(csv_path, output_path, dataset, label_map=None, label_source=None):
    source, output = Path(csv_path), Path(output_path)
    if label_map is not None and not label_source:
        raise ValueError('An explicit label mapping requires its documentation in label_source')
    if label_map is not None and (not isinstance(label_map, dict) or not label_map or
            not all(isinstance(k, str) and v in LABELS for k, v in label_map.items())):
        raise ValueError('Label mappings must map CSV strings to legitimate, spam, phishing or unreviewed')
    source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
    csv.field_size_limit(16 * 1024 * 1024)
    tasks, skipped = [], Counter()
    with source.open(encoding='utf-8-sig', newline='') as stream:
        reader = csv.DictReader(stream)
        columns = {name.strip().lower(): name for name in reader.fieldnames or []}
        body_col = next((columns[c] for c in ('body', 'text', 'content', 'message') if c in columns), None)
        label_col = next((columns[c] for c in ('label', 'class') if c in columns), None)
        if not body_col or not label_col:
            raise ValueError('CSV requires a named body/text/content/message column and label/class column')
        for index, row in enumerate(reader):
            if None in row or any(v is None for v in row.values()):
                raise ValueError(f'Malformed CSV record {index}: column count mismatch')
            body = row[body_col]
            if not body.strip():
                skipped['empty_body'] += 1
                continue
            raw_label = row[label_col].strip()
            automatic = {'ham': 'legitimate', 'legitimate': 'legitimate',
                         'spam': 'spam', 'phishing': 'phishing'}
            mapping = label_map if label_map is not None else automatic
            label = mapping.get(raw_label, 'unreviewed')
            if label_map is not None and raw_label not in label_map:
                raise ValueError(f'Unmapped source label {raw_label!r} in record {index}')
            headers = []
            for column, name in [('sender', 'From'), ('receiver', 'To'), ('date', 'Date'), ('subject', 'Subject')]:
                value = row.get(columns.get(column), '')
                if value:
                    headers.append(f'{name}: {" ".join(value.splitlines())}')
            content = '\n'.join(headers) + '\n\n' + body if headers else body
            provenance = {'converter_version': VERSION, 'dataset': dataset,
                          'source_file': source.as_posix(), 'source_sha256': source_hash,
                          'source_record_index': index, 'original_label': raw_label,
                          'label_mapping': dict(mapping), 'label_source': label_source,
                          'label_mapping_verified': bool(label_source) or raw_label in automatic,
                          'content_sha256': fingerprint(content),
                          'missing_headers': [name for col, name in [('sender','From'),('receiver','To'),('date','Date')]
                                              if not row.get(columns.get(col), '')]}
            tasks.append({'task_id': f'{dataset.upper()}_{index}', 'task_type': 'email_analysis',
                          'content': content, 'label': label, 'provenance': provenance})
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(tasks, ensure_ascii=False, indent=2), encoding='utf-8')
    summary = {'converter_version': VERSION, 'source_sha256': source_hash,
               'tasks': len(tasks), 'labels': dict(Counter(t['label'] for t in tasks)),
               'skipped': dict(skipped), 'label_source': label_source,
               'warning': 'Source spam/positive is not automatically confirmed phishing.'}
    output.with_suffix('.manifest.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print(json.dumps(summary, indent=2))
    return tasks


def conversion_cli(dataset, default_source, default_output):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', default=default_source)
    parser.add_argument('--output', default=default_output)
    parser.add_argument('--label-map', type=json.loads, help='Explicit JSON mapping; requires --label-source')
    parser.add_argument('--label-source', help='Documentation or analyst verification of the mapping')
    args = parser.parse_args()
    convert_email_csv(args.source, args.output, dataset, args.label_map, args.label_source)
